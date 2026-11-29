#!/usr/bin/env python3
"""cnapp_service_claims.py: onboarding claims (adversarial review 2026-11-22, A-6).

Mixed into ``cnapp_service.PlatformService``. ``hub/cnapp_claims.py`` records who has
claimed an AWS account id or a root scope uid; this module decides what a claim does to
the records the rest of the hub reads.

THE HOLDER. Every other table keys an account or a scope by its id alone, so an id's
records (the ``accounts`` row and its ``workspace_accounts`` binding, or a connection
with its root scope) exist once and belong to one workspace: the HOLDER. The first
workspace to onboard an id holds it, as before. What changed is that holding is no
longer owning:

* A holder whose claim is not validated keeps nobody out. Another workspace that
  onboards the same id gets a claim of its own, with its own secret under its own name,
  and no records. Whichever validates first owns the id.
* When a workspace that is not the holder validates, the id's records are rewritten as
  its own (``_take_over_account`` / ``_take_over_scope``) and everything stored under
  the id by the earlier, never-validated holder is deleted first. The earlier claims end
  ``refused`` with the reason.
* A workspace that HAS validated an id keeps it: another workspace's onboarding is the
  same conflict it always was.

RELEASE. The owning workspace's administrator can release a claim. A pending claim is
simply ended. For the holder, scanning stops (the account or the connection is
disabled) and an AWS account's ExternalId reference is dropped, so nobody can validate
with the trust that was deployed for the old claim. The id's records, and every finding
and scan stored under it, STAY in the releasing workspace and are never moved to the
next claimant:

* released without ever having validated: another workspace may claim the id and, when
  it validates, takes it over as above;
* released after validating: the stored findings and history remain readable in the
  releasing workspace, which may claim the id again. Another workspace is still refused,
  because nothing in this hub can yet delete an owner's stored history for one id with
  the completeness a hand-over needs (``PURGE_KEEP`` covers a never-validated holder
  only, whose rows are nobody's findings).
"""
from __future__ import annotations

import json
import secrets
from typing import List, Optional, Tuple

from engine import cnapp_provider, cnapp_ref
from hub import cnapp_claims, cnapp_onboarding, cnapp_validate
from hub.cnapp_claims import (EXPIRED, PENDING, RELEASED, VALIDATED, ClaimConflict,
                              ClaimError)
from hub.cnapp_validate import ConnectionHealth

#: The columns that key a row to an account or a scope.
KEY_COLUMNS = ("account", "account_id", "scope_uid")

#: Tables keyed by an account or scope that a take-over does NOT clear, and why. Every
#: other table with one of ``KEY_COLUMNS`` is cleared for the id, so a table added later
#: is cleared without being named here (``tests/test_onboarding_claims.py`` holds that
#: every name below is a real keyed table).
PURGE_KEEP = {
    "accounts": "the account's own record, rewritten for the workspace that validated",
    "workspace_accounts": "the binding, moved to the workspace that validated",
    "scopes": "the scope's own record",
    "workspace_scopes": "the binding, moved to the workspace that validated",
    "usage_events": "the billing ledger: what the earlier workspace used is still owed",
    "principal_usage": "the billing ledger",
    "notification_log": "the earlier workspace's own delivery ledger, read only through "
                        "its connectors",
    "digest_log": "the earlier workspace's own delivery ledger",
}


def _keyed_tables(be) -> List[Tuple[str, str]]:
    """(table, column) for every table that keys a row to an account or a scope, read
    from the database itself so a new table cannot be forgotten."""
    from store.aws_state_dialect import PostgresDialect
    marks = ", ".join("?" * len(KEY_COLUMNS))
    if isinstance(getattr(be, "dialect", None), PostgresDialect):
        rows = be.query_all(
            "SELECT table_name AS t, column_name AS c FROM information_schema.columns "
            f"WHERE table_schema = current_schema() AND column_name IN ({marks}) "
            "ORDER BY table_name, column_name", KEY_COLUMNS)
        return [(dict(r)["t"], dict(r)["c"]) for r in rows]
    out = []
    for r in be.query_all("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"):
        table = dict(r)["name"]
        for col in be.query_all(f"PRAGMA table_info({table})"):       # noqa: S608
            if dict(col)["name"] in KEY_COLUMNS:
                out.append((table, dict(col)["name"]))
    return out


class OnboardingClaimsService:
    """The claim methods of PlatformService.

    Expects these attributes from the class it is mixed into: ``registry``,
    ``workspaces``, ``scopes``, ``state``, ``results``, ``clock``, ``secret_reader``,
    ``secret_writer``, ``id_gen``, ``scope_session_factory``, ``claim_ttl_seconds``,
    ``_provider_registry``.
    """

    # ── the store ───────────────────────────────────────────────────────────
    @property
    def claims(self) -> Optional[cnapp_claims.ClaimStore]:
        """The claim store, on the registry's database. None on a single-tenant hub (no
        WorkspaceStore): with one tenant there is nobody to claim an id from."""
        if self.workspaces is None or getattr(self.registry, "_be", None) is None:
            return None
        if getattr(self, "_claims", None) is None:
            self._claims = cnapp_claims.ClaimStore(
                self.registry._be, ttl=getattr(self, "claim_ttl_seconds", None),
                now=lambda: int(self.clock()))
        return self._claims

    # ── who holds an id, and whether they proved it ─────────────────────────
    @staticmethod
    def _claim_provider(subject: str) -> str:
        return (cnapp_ref.provider_of_scope(subject)
                if cnapp_ref.is_scope_uid(subject) else "aws")

    def _holder(self, subject: str) -> Optional[dict]:
        """The workspace that holds ``subject``'s records, or None when nobody does. For
        another cloud's scope, only a connection's ROOT scope is held by a claim; a
        scope discovered under one belongs to that connection."""
        if self.workspaces is None:
            return None
        provider = self._claim_provider(subject)
        if provider == "aws":
            ws = self.workspaces.workspace_of_account(subject)
            return {"workspace_id": ws, "provider": "aws"} if ws else None
        conn = self.scopes.root_connection(subject) if self.scopes is not None else None
        if conn is None:
            return None
        return {"workspace_id": conn["workspace_id"], "provider": provider,
                "connection_id": conn["connection_id"], "status": conn["status"]}

    def _holder_is_active(self, subject: str, holder: dict) -> bool:
        """Is the holder's record active now? Only a successful validation or scan makes
        it so, which is what lets a claim written before v60, or a status set by a
        worker, count without a second bookkeeping path."""
        if holder["provider"] == "aws":
            acct = self.registry.get_account(subject) or {}
            return acct.get("onboarding_status") == "active"
        return holder.get("status") == "active"

    def _holder_claim(self, subject: str) -> Optional[dict]:
        """The holder's claim on ``subject``, written first when the binding predates
        claims, and brought up to ``validated`` when the holder's record is active."""
        claims = self.claims
        holder = self._holder(subject) if claims is not None else None
        if holder is None:
            return None
        from store import cnapp_backend
        ws = holder["workspace_id"]
        cnapp_backend.backfill_onboarding_claims(
            self.registry._be, now=int(self.clock()), ttl=claims.ttl, subject=subject)
        row = claims.live(subject, ws) or claims.latest(subject, ws)
        if (row is not None and row["status"] in (PENDING, EXPIRED)
                and self._holder_is_active(subject, holder)):
            row = claims.mark_validated(subject, holder["provider"], ws)
        return row

    def _holder_proved(self, subject: str) -> bool:
        """Has the holding workspace ever validated ``subject``? Then what is stored
        under the id is its findings, and the id is not another workspace's to take."""
        holder = self._holder(subject)
        if self.claims is None or holder is None:
            return False
        self._holder_claim(subject)
        return (self.claims.ever_validated(subject, holder["workspace_id"])
                or self.results.get_latest(subject) is not None)

    def claim_allows_validation(self, subject: str) -> Optional[str]:
        """Why the holder of ``subject`` may not validate it now, or None. An expired or
        released claim is validated only after onboarding again: the trust deployed for
        it is no longer something the hub should act on by itself."""
        row = self._holder_claim(subject)
        if row is None or row["status"] in (PENDING, VALIDATED):
            return None
        thing = cnapp_claims.noun(self._claim_provider(subject))
        if row["status"] == EXPIRED:
            return (f"the onboarding claim on this {thing} expired before it was "
                    f"validated. Start onboarding again to renew it")
        if row["status"] == RELEASED:
            return (f"this {thing} was released by its workspace. Onboard it again to "
                    f"claim it")
        return row.get("reason") or f"the onboarding claim on this {thing} has ended"

    def claim_validated(self, subject: str) -> Optional[dict]:
        """The holder of ``subject`` proved control (a validation or a scan succeeded):
        its claim becomes validated and every other workspace's pending claim on the
        same id ends refused. Called wherever an account or a connection becomes active."""
        claims = self.claims
        holder = self._holder(subject) if claims is not None else None
        if holder is None:
            return None
        return claims.mark_validated(subject, holder["provider"], holder["workspace_id"])

    def _claim_view(self, row: Optional[dict]) -> Optional[dict]:
        if row is None:
            return None
        holder = self._holder(row["subject"])
        return self.claims.view(row, holder=bool(
            holder and holder["workspace_id"] == row["workspace_id"]))

    # ── reads for the API ───────────────────────────────────────────────────
    def list_claims(self, *, workspace_id: Optional[str] = None) -> List[dict]:
        """The workspace's onboarding claims, every status, oldest first."""
        if self.claims is None:
            return []
        return [self._claim_view(r)
                for r in self.claims.list(self._scoped_ws(workspace_id))]

    def get_claim(self, claim_id: str, *, workspace_id: Optional[str] = None
                  ) -> Optional[dict]:
        """One claim, or None when it is not this workspace's (the API's 404)."""
        if self.claims is None:
            return None
        return self._claim_view(self.claims.get(claim_id, self._scoped_ws(workspace_id)))

    def claim_ref_used_elsewhere(self, workspace_id: str, ref: str) -> bool:
        """Does ANOTHER workspace's live claim already name this secret? The claim twin
        of ``ScopeStore.credential_ref_used_elsewhere``: a pending claim holds a
        credential reference before any connection does, and a second workspace naming
        the same secret would validate as the first. Compared by secret name."""
        if self.claims is None:
            return False
        from hub import cnapp_secrets
        want = cnapp_secrets.name_key(str(ref).split("://", 1)[-1])
        for row in self.claims.list(None):
            if row["workspace_id"] == workspace_id or row["status"] not in (PENDING, VALIDATED):
                continue
            theirs = self.claims.material(row).get("credential_ref")
            if theirs and cnapp_secrets.name_key(str(theirs).split("://", 1)[-1]) == want:
                return True
        return False

    def claim_workspace(self, claim_id: str) -> Optional[str]:
        """The workspace a claim belongs to (the API's status check for a platform
        administrator who selected no workspace)."""
        row = self.claims.get(claim_id) if self.claims is not None else None
        return row["workspace_id"] if row else None

    def claim_awaiting_validation(self, account_id: str, workspace_id: Optional[str]
                                  ) -> Optional[dict]:
        """``workspace_id``'s live claim on an AWS account whose records another
        workspace holds: the caller ``POST /accounts/{id}/validate`` must not answer 404."""
        if self.claims is None or not workspace_id:
            return None
        holder = self._holder(account_id)
        if holder is None or holder["workspace_id"] == workspace_id:
            return None
        return self.claims.live(account_id, workspace_id)

    # ── AWS: a claim on an account another workspace holds ──────────────────
    def _onboard_as_claimant(self, account_id: str, ws: str, *, region: str, method: str,
                             alias: str, partition: str, hub_role_arn: str,
                             template_url: str) -> Optional[dict]:
        """``init_onboarding`` for a workspace that is not the account's holder. None
        when ``ws`` is, or is about to become, the holder (the caller's own path).
        ValueError when the holder has validated. Otherwise a pending claim with its OWN
        ExternalId, stored under its own secret name: the holder's is never read,
        returned or overwritten, so only whoever deploys the role for THIS claim can
        validate it."""
        claims = self.claims
        holder = self._holder(account_id) if claims is not None else None
        if holder is None or holder["workspace_id"] == ws:
            return None
        if self._holder_proved(account_id):
            # Never name the other workspace: the caller is, by definition, not in it.
            raise ValueError(f"account {account_id} is already bound to another workspace")
        mine = claims.live(account_id, ws)
        ref = claims.material(mine).get("external_id_ref")
        if ref:
            external_id = cnapp_onboarding.resolve_external_id(
                ref, secret_reader=self.secret_reader, region=region) or ""
            launch = cnapp_onboarding.build_launch_url(template_url, hub_role_arn,
                                                       external_id, region)
            cli = cnapp_onboarding.build_cli(template_url, hub_role_arn, external_id, region)
        else:
            name = f"{account_id}-c{secrets.token_hex(4)}"
            init = cnapp_onboarding.init_onboarding(
                account_id, region, id_gen=self.id_gen,
                secret_writer=lambda _account, value: self.secret_writer(name, value),
                hub_role_arn=hub_role_arn, cfn_template_url=template_url)
            ref, launch, cli = init.external_id_ref, init.cfn_launch_url, init.cli
        claim = claims.claim(account_id, "aws", ws, material={
            "external_id_ref": ref, "region": region, "method": method, "alias": alias,
            "partition": partition})
        return {"account_id": account_id, "role_name": cnapp_onboarding.ROLE_NAME,
                "external_id_ref": ref, "reused": bool(mine), "partition": partition,
                "cfn_launch_url": launch, "cli": cli, "claim": self._claim_view(claim)}

    def _note_holder_claim(self, subject: str, workspace_id: str, *,
                           material: Optional[dict] = None,
                           created_by: str = "") -> Optional[dict]:
        """The holder onboarded (again): make or renew its claim. A claim it had released
        starts over as pending, and the account it disabled is pending again with it."""
        claims = self.claims
        if claims is None:
            return None
        provider = self._claim_provider(subject)
        # Read through ``_holder_claim`` so a binding that predates claims gets its row,
        # and an account that is already active is renewed as validated, not as pending.
        before = (self._holder_claim(subject)
                  or claims.live(subject, workspace_id)
                  or claims.latest(subject, workspace_id))
        claim = claims.claim(subject, provider, workspace_id, material=material,
                             created_by=created_by)
        if before is not None and before["status"] == RELEASED and provider == "aws":
            self.registry.set_onboarding_status(subject, "pending", self.clock())
        return self._claim_view(claim)

    def validate_claimed_account(self, account_id: str, workspace_id: str, *,
                                 org_mode: bool = False,
                                 region: Optional[str] = None) -> dict:
        """Validate ``workspace_id``'s claim on an account whose records another
        workspace holds: assume the role with THIS claim's ExternalId. Success makes the
        account this workspace's (``_take_over_account``). A failure changes nothing
        about the holder's account and leaves the claim pending. KeyError when the
        workspace has no claim; ClaimError when the claim can no longer validate."""
        claims = self.claims
        claim = claims.live(account_id, workspace_id) if claims is not None else None
        if claim is None:
            ended = claims.latest(account_id, workspace_id) if claims is not None else None
            if ended is None:
                raise KeyError(account_id)
            raise ClaimError(ended.get("reason") or "this onboarding claim has ended")
        m = claims.material(claim)
        partition = m.get("partition") or "aws"
        self._hub_for(partition)
        role_arn = self._role_arn(account_id, partition)
        use_region = self._validation_region(
            {"role_arn": role_arn, "enabled_regions": [m.get("region") or "us-east-1"]},
            region or m.get("region"))
        external_id = cnapp_onboarding.resolve_external_id(
            m.get("external_id_ref"), secret_reader=self.secret_reader, region=use_region)
        now = self.clock()
        result = cnapp_validate.validate_connection(
            expected_account_id=account_id, role=role_arn, now_epoch=now,
            assume_role_fn=self.assume_role_fn, client_factory=self.client_factory,
            external_id=external_id, region=use_region, org_mode=org_mode)
        if result.health == ConnectionHealth.HEALTHY:
            self._take_over_account(account_id, workspace_id, m, role_arn)
            self.registry.record_health(account_id, role_arn, result, now,
                                        region=use_region, org_mode=org_mode)
            self._meter("account.onboarded", event_key=account_id, account_id=account_id,
                        workspace_id=workspace_id, meta={"method": m.get("method")})
        out = result.to_dict()
        out["claim"] = self._claim_view(claims.latest(account_id, workspace_id))
        return out

    # ── clearing what a never-validated holder stored ───────────────────────
    def _purge_unproved(self, uids: List[str]) -> None:
        """Delete every row stored under these ids, before a workspace that proved
        control takes them over. Only ever called for a holder that never validated, so
        nothing here is anybody's findings: it is whatever was pushed at, or configured
        on, an id its claimant did not prove. Tables come from the database
        (``_keyed_tables``) minus ``PURGE_KEEP``. Each delete is its own statement and a
        refused one (a foreign key whose child has not gone yet) is retried after the
        others; ClaimError when some table still cannot be cleared, and then nothing is
        taken over."""
        be = self.registry._be
        tables = [(t, c) for t, c in _keyed_tables(be) if t not in PURGE_KEEP]
        for uid in uids:
            if self.state is not None:
                self.state.purge_ingest(uid)             # SBOM child tables keyed by snapshot
            be.execute("DELETE FROM scm_run_docs WHERE run_id IN "
                       "(SELECT run_id FROM scm_runs WHERE account_id = ?)", (uid,))
            todo = list(tables)
            while todo:
                failed = []
                for table, col in todo:
                    try:
                        be.execute(f"DELETE FROM {table} WHERE {col} = ?", (uid,))  # noqa: S608
                    except (KeyboardInterrupt, SystemExit):
                        raise
                    except Exception:                     # noqa: BLE001 - retried below
                        failed.append((table, col))
                if len(failed) == len(todo):
                    raise ClaimError("what an earlier claimant stored under this id could "
                                     "not be cleared, so it was not taken over "
                                     f"({', '.join(t for t, _ in failed)})")
                todo = failed

    def _take_over_account(self, account_id: str, workspace_id: str, material: dict,
                           role_arn: str) -> None:
        """``workspace_id`` proved control of an account another workspace held without
        ever validating it. The account's records become this workspace's, written from
        its own claim, and nothing of the earlier claimant's survives under the id."""
        claims, be = self.claims, self.registry._be
        if self._holder_proved(account_id):
            raise ClaimConflict(f"account {account_id} is already bound to another "
                                f"workspace")
        self._purge_unproved([account_id])
        now = int(self.clock())
        with be.serialized(), be.transaction():
            claims.mark_validated(account_id, "aws", workspace_id)
            be.execute("UPDATE workspace_accounts SET workspace_id = ?, created_at = ? "
                       "WHERE account_id = ?", (workspace_id, now, account_id))
            be.execute(
                "UPDATE accounts SET alias = ?, org_id = NULL, onboarding_method = ?, "
                "onboarding_status = 'active', role_arn = ?, external_id_ref = ?, "
                "enabled_regions = ?, scan_schedule = NULL, health = 'unknown', "
                "health_detail = NULL, last_scan_at = NULL, first_seen_at = ?, "
                "updated_at = ? WHERE account_id = ?",
                (material.get("alias") or "", material.get("method") or "single", role_arn,
                 material.get("external_id_ref"),
                 json.dumps([material.get("region") or "us-east-1"]), now, now, account_id))

    def _take_over_scope(self, root: str, workspace_id: str, claim: dict, *,
                         health: str, detail: Optional[str]) -> dict:
        """The scope twin of ``_take_over_account``: the holder's connection is rewritten
        from this workspace's claim and bound to it, with the scopes under it."""
        claims, store = self.claims, self.scopes
        holder = self._holder(root)
        if holder is None or self._holder_proved(root):
            raise ClaimConflict(f"scope {root} is already connected")
        self._purge_unproved(store.descendants(root))
        m = claims.material(claim)
        with self.registry._be.serialized(), self.registry._be.transaction():
            claims.mark_validated(root, holder["provider"], workspace_id)
            conn = store.replace_connection(
                holder["connection_id"], workspace_id, m,
                created_by=claim.get("created_by") or "", status="active", health=health,
                detail=detail, now=int(self.clock()))
            claims.set_material(claim["claim_id"], {"connection_id": conn["connection_id"]})
        return conn

    # ── another cloud: claim a root scope ───────────────────────────────────
    def claim_secret_suffix(self, root: str, workspace_id: str) -> str:
        """What to add to a scope-derived secret name before a connect flow stores a
        credential for ``root``. Empty when this workspace will hold the scope. A random
        suffix when another workspace holds it without having validated: the holder's
        secret has the plain name, and a second claimant must never overwrite it.
        ScopeConflict, before anything is stored, when the scope cannot be claimed."""
        from hub import cnapp_scopes
        conflict = cnapp_scopes.ScopeConflict(f"scope {root} is already connected")
        if self.scopes.get_scope(root) is None:
            return ""
        holder = self._holder(root) if self.claims is not None else None
        if holder is None:
            raise conflict                  # no claims on this hub, or a discovered scope
        if holder["workspace_id"] == workspace_id:
            row = self._holder_claim(root)
            if row is not None and row["status"] in (RELEASED, EXPIRED):
                return ""                   # claiming its own scope again
            raise conflict
        if self._holder_proved(root):
            raise conflict
        return "-c" + secrets.token_hex(4)

    def claim_connection(self, workspace_id: str, body: dict, *,
                         created_by: str = "") -> dict:
        """Create a connection for ``workspace_id``, or, when another workspace already
        holds the root scope without having validated it, a pending CLAIM that carries
        what the connection would have held. Every connect route goes through here.

        The answer is the connection record (with ``claim``), or the same shape with
        ``connection_id`` None and ``pending_claim`` True. ScopeConflict when the scope
        is this workspace's already, or another workspace has validated it."""
        from hub import cnapp_scopes
        store, claims = self.scopes, self.claims
        if claims is None:
            return store.create_connection(workspace_id, body, created_by=created_by)
        rec = store.check_connection(body)
        root, provider = rec["root_scope_uid"], rec["provider"]
        conflict = cnapp_scopes.ScopeConflict(f"scope {root} is already connected")
        if store.get_scope(root) is None:
            conn = store.create_connection(workspace_id, body, created_by=created_by)
            claim = self._note_holder_claim(
                root, workspace_id, material={"connection_id": conn["connection_id"]},
                created_by=created_by)
            return {**conn, "claim": claim}
        holder = self._holder(root)
        if holder is None:
            raise conflict                  # a scope discovered under another connection
        if holder["workspace_id"] == workspace_id:
            row = self._holder_claim(root)
            if row is None or row["status"] not in (RELEASED, EXPIRED):
                raise conflict
            conn = store.replace_connection(
                holder["connection_id"], workspace_id, rec, created_by=created_by,
                status="pending", now=int(self.clock()))
            claim = self._note_holder_claim(
                root, workspace_id, material={"connection_id": conn["connection_id"]},
                created_by=created_by)
            return {**conn, "claim": claim}
        if self._holder_proved(root):
            raise conflict
        claim = claims.claim(root, provider, workspace_id, material=rec,
                             created_by=created_by)
        return {**store.pending_view(workspace_id, rec, created_by=created_by,
                                     at=claim["created_at"]),
                "claim": self._claim_view(claim), "pending_claim": True}

    def _validate_claimed_scope(self, claim: dict, workspace_id: str) -> dict:
        """Validate a claim on a root scope another workspace holds: open a session with
        THIS claim's credential and make the provider's cheapest read. Success takes the
        scope over; anything else leaves the claim pending and the holder untouched."""
        root = claim["subject"]
        m = self.claims.material(claim)
        conn = {"connection_id": claim["claim_id"], "workspace_id": workspace_id,
                "provider": m.get("provider"), "environment": m.get("environment"),
                "root_scope_uid": root, "display_name": m.get("display_name") or "",
                "auth_method": m.get("auth_method"),
                "credential_ref": m.get("credential_ref"),
                "trust_binding": json.loads(m.get("trust_binding_json") or "{}"),
                "status": "pending", "health": "unknown"}
        try:
            plugin = self._provider_registry().for_scope(root)
        except cnapp_provider.UnknownProvider as e:
            raise ValueError(str(e)) from None
        if not callable(getattr(plugin, "probe", None)):
            raise ValueError(f"validation is not available for {conn['provider']} yet")

        def pending(health: str, detail: str) -> dict:
            return {"connection_id": None, "health": health, "detail": detail,
                    "status": "pending",
                    "claim": self._claim_view(self.claims.get(claim["claim_id"]))}
        try:
            session = self.scope_session_factory(plugin, conn, root)
            seen = dict(plugin.probe(session))
        except cnapp_provider.IdentityMismatch as e:
            return pending("unauthorized", str(e))
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as e:                            # noqa: BLE001
            cls = plugin.classify_error(e)
            return pending("unauthorized" if cls == "unauthorized" else "degraded",
                           f"{type(e).__name__}: {e}"[:500])
        healthy, detail = bool(seen.pop("healthy", False)), str(seen.pop("detail", ""))
        health = "healthy" if healthy else "degraded"
        taken = self._take_over_scope(root, workspace_id, claim, health=health,
                                      detail=detail[:500] or None)
        return {"connection_id": taken["connection_id"], "health": health,
                "detail": detail[:500], "status": "active", **seen,
                "claim": self._claim_view(self.claims.get(claim["claim_id"]))}

    # ── the two claim actions ───────────────────────────────────────────────
    def validate_claim(self, claim_id: str, *, workspace_id: Optional[str] = None) -> dict:
        """Validate one claim, whoever holds the id. KeyError when it is not this
        workspace's; ClaimError when it has ended; ValueError when it cannot be validated."""
        claims = self.claims
        claim = claims.get(claim_id, self._scoped_ws(workspace_id)) if claims else None
        if claim is None:
            raise KeyError(claim_id)
        if claim["status"] not in (PENDING, VALIDATED):
            raise ClaimError(claim.get("reason") or "this onboarding claim has ended")
        subject, ws = claim["subject"], claim["workspace_id"]
        holder = self._holder(subject)
        mine = holder is not None and holder["workspace_id"] == ws
        if claim["provider"] == "aws":
            if mine:
                return {**self.validate_account(subject),
                        "claim": self._claim_view(claims.latest(subject, ws))}
            return self.validate_claimed_account(subject, ws)
        if mine:
            return {**self.validate_connection(holder["connection_id"], workspace_id=ws),
                    "claim": self._claim_view(claims.latest(subject, ws))}
        return self._validate_claimed_scope(claim, ws)

    def release_claim(self, claim_id: str, *, workspace_id: Optional[str] = None,
                      released_by: str = "") -> dict:
        """Give a claim up (see the module docstring for what stays where). KeyError
        when it is not this workspace's; ClaimError when it has already ended."""
        claims = self.claims
        claim = claims.get(claim_id, self._scoped_ws(workspace_id)) if claims else None
        if claim is None:
            raise KeyError(claim_id)
        if claim["status"] not in (PENDING, VALIDATED):
            raise ClaimError(claim.get("reason") or "this onboarding claim has ended")
        subject, ws = claim["subject"], claim["workspace_id"]
        holder = self._holder(subject)
        now = int(self.clock())
        be = self.registry._be
        with be.transaction():
            if holder is not None and holder["workspace_id"] == ws:
                if claim["provider"] == "aws":
                    # No scan, no schedule, and no ExternalId on record: validating again
                    # needs a new onboarding, with a new ExternalId to deploy.
                    be.execute(
                        "UPDATE accounts SET onboarding_status = 'disabled', "
                        "external_id_ref = NULL, scan_schedule = NULL, updated_at = ? "
                        "WHERE account_id = ?", (now, subject))
                else:
                    self.scopes.set_connection_health(
                        holder["connection_id"], health="unknown", status="disabled",
                        detail="released by its workspace", now=now)
                    for uid in self.scopes.descendants(subject):
                        be.execute("DELETE FROM scope_schedules WHERE scope_uid = ?", (uid,))
            who = f" ({released_by})" if released_by else ""
            ended = claims.end(claim_id, RELEASED, cnapp_claims.RELEASED_REASON + who)
        return self._claim_view(ended)
