#!/usr/bin/env python3
"""cnapp_scopes.py — cloud connections and scopes for every non-AWS provider (F4 of
docs/MULTICLOUD_ROADMAP.md, schema v27).

WHAT IS STORED HERE, AND WHAT IS NOT
------------------------------------
A **scope** is the unit MonitorCloud scans and bills: an Azure subscription, a GCP project,
an OCI tenancy, an Alibaba account, a Kubernetes cluster. A **connection** is how the hub
reaches a root scope: provider, sovereign environment, auth method, and a credential
held only as a secret REFERENCE.

AWS accounts are scopes as well, but they are NOT stored here. They live in ``accounts``
with their own onboarding lifecycle, and the hub projects them as scopes at read time
(``PlatformService.list_scopes``). Mirroring them into a second table would create two
sources of truth for the same account, so the schema's CHECKs refuse ``aws`` outright.

WRITES ARE VALIDATED, AND THE CREDENTIAL RULES ARE THE CHARTER'S
---------------------------------------------------------------
* The provider, environment, auth method and root scope kind must be ones this hub
  knows. The root scope uid is BUILT by ``engine/cnapp_ref.scope_uid``, so a stored uid
  always parses back.
* ``credential_ref`` must be a secret reference THIS hub can resolve — a scheme of
  its configured backend (``cnapp_secrets.resolvable_schemes``) — never a value. A ref
  the hub cannot resolve would store a connection that reads as configured and can
  never authenticate. It is required for methods that need a stored credential, and
  refused for keyless ones, which have nothing to store.
* ``trust_binding`` is NON-secret configuration (a tenant id, a WIF pool, a role name).
  A key that looks like it names a secret is refused, because the field is persisted in
  clear.
* A long-lived SHARED secret (client secret, service-account key, AccessKey, registered
  token) is accepted with a warning, not silently: roadmap §3.3 rates such a connection
  DEGRADED.

TENANT ISOLATION
----------------
A scope belongs to exactly one workspace through ``workspace_scopes``, and a descendant
inherits its nearest bound ancestor's workspace through ``scope_closure``. So binding a
management group binds everything discovered under it, and a cross-tenant lookup sees
nothing.
"""
from __future__ import annotations

import json
import re
import time
import uuid
from typing import Dict, List, Optional, Tuple

from engine import cnapp_endpoints, cnapp_ref
from hub.cnapp_onboarding import _RESOLVABLE_SCHEMES

#: The providers stored here. AWS is deliberately absent (see the module docstring).
PROVIDERS = tuple(p for p in cnapp_ref.PROVIDERS if p != "aws")

#: Sovereign environments per provider, default first. Derived from the endpoint
#: registry, so a connection can name only an environment whose hosts are known.
ENVIRONMENTS: Dict[str, Tuple[str, ...]] = {p: cnapp_endpoints.names(p) for p in PROVIDERS}

#: auth method -> credential class. "keyless": federated, nothing stored.
#: "asymmetric": a private key the hub holds behind a secret ref. "shared_secret": a
#: long-lived bearer secret, accepted but DEGRADED (roadmap §3.3).
AUTH_METHODS: Dict[str, Dict[str, str]] = {
    "azure": {"federated_credential": "keyless", "managed_identity": "keyless",
              "certificate": "asymmetric", "client_secret": "shared_secret"},
    "gcp": {"workload_identity_federation": "keyless",
            "service_account_key": "shared_secret"},
    "oracle": {"instance_principal": "keyless", "cross_tenancy": "keyless",
               "api_key": "asymmetric"},
    "alibaba": {"oidc_role": "keyless", "ecs_role": "keyless",
                "access_key": "shared_secret"},
    "kubernetes": {"cloud_token": "keyless", "collector": "keyless",
                   "registered_token": "shared_secret"},
}

#: trust_binding is persisted in clear, so a key naming a secret is refused outright.
_SECRETISH_KEY = re.compile(r"secret|password|passphrase|private|token|credential",
                            re.IGNORECASE)
_MAX_TRUST_BINDING = 4096
_CONNECTION_ID = re.compile(r"^conn-[0-9a-f]{12}$")
LIFECYCLES = ("discovered", "in_scope", "excluded", "gone")

CONN_COLS = ("connection_id", "workspace_id", "provider", "environment", "root_scope_uid",
             "display_name", "auth_method", "credential_ref", "trust_binding_json",
             "status", "health", "health_detail", "created_by", "created_at", "updated_at")
SCOPE_COLS = ("scope_uid", "provider", "kind", "native_id", "parent_uid", "connection_id",
              "display_name", "lifecycle", "billable", "first_seen_at", "updated_at")
SCAN_COLS = ("job_id", "scope_uid", "status", "requested_by", "queued_at", "started_at",
             "finished_at", "heartbeat_at", "findings_count", "error")
CONNECTION_HEALTH = ("unknown", "validating", "healthy", "degraded", "unauthorized")
CONNECTION_STATUS = ("pending", "active", "denied", "disabled")


class ScopeError(ValueError):
    """A write the store refuses. Carries a message meant for the operator."""


class ScopeConflict(ScopeError):
    """The scope (or the connection's root scope) already exists."""


def _validate_connection(body: dict, resolvable_schemes: Tuple[str, ...]) -> dict:
    provider = body.get("provider")
    if provider == "aws":
        raise ScopeError("AWS accounts are onboarded through POST /accounts, not as a "
                         "connection. They keep their own onboarding lifecycle")
    if provider not in PROVIDERS:
        raise ScopeError(f"provider must be one of {list(PROVIDERS)}")
    env = body.get("environment") or ENVIRONMENTS[provider][0]
    if env not in ENVIRONMENTS[provider]:
        raise ScopeError(f"{provider} environment must be one of {list(ENVIRONMENTS[provider])}")
    method = body.get("auth_method")
    if method not in AUTH_METHODS[provider]:
        raise ScopeError(f"{provider} auth_method must be one of {list(AUTH_METHODS[provider])}")
    cls = AUTH_METHODS[provider][method]
    ref = body.get("credential_ref") or None
    if cls == "keyless":
        if ref:
            raise ScopeError(f"{method} is keyless: there is no credential to store, so "
                             f"credential_ref must be empty")
    else:
        if not ref:
            raise ScopeError(f"{method} needs a credential_ref (a secret reference)")
        # Never echo the ref: a schemeless value here would BE the secret.
        if not str(ref).startswith(_RESOLVABLE_SCHEMES):
            raise ScopeError(f"credential_ref must be a secret reference. A credential "
                             f"VALUE is never stored")
        if not resolvable_schemes:
            raise ScopeError("this hub has no secret backend configured "
                             "(CNAPP_SECRETS_BACKEND), so it could never resolve a "
                             "credential_ref. Configure one, or use a keyless method")
        if not str(ref).startswith(resolvable_schemes):
            raise ScopeError(f"this hub resolves {list(resolvable_schemes)} references "
                             f"and cannot resolve a {str(ref).split('://', 1)[0]!r} one")
    trust = body.get("trust_binding") or {}
    if not isinstance(trust, dict):
        raise ScopeError("trust_binding must be an object")
    for k, v in trust.items():
        if not isinstance(k, str) or not isinstance(v, (str, int, bool)):
            raise ScopeError("trust_binding holds string keys and scalar values only")
        if _SECRETISH_KEY.search(k):
            raise ScopeError(f"trust_binding key {k!r} names a secret. trust_binding is "
                             f"stored unencrypted, so a secret must go behind credential_ref")
    if provider == "kubernetes" and method != "collector":
        # A pull method connects to this address with a bearer token, so it is checked here
        # as well as before every request (engine/k8s_source.api_server_problem). The
        # collector pushes its snapshots, and the hub connects to nothing.
        from engine import k8s_source
        problem = k8s_source.api_server_problem(str(trust.get("api_server") or ""))
        if problem:
            raise ScopeError(f"trust_binding.api_server: {problem}")
        if not str(trust.get("ca_sha256") or "").startswith("sha256:"):
            raise ScopeError("trust_binding.ca_sha256 must pin the cluster's CA "
                             "(sha256:<hex>)")
    trust_json = json.dumps(trust, sort_keys=True)
    if len(trust_json) > _MAX_TRUST_BINDING:
        raise ScopeError("trust_binding is too large")
    try:
        root = cnapp_ref.scope_uid(provider, body.get("root_scope_kind") or "",
                                   str(body.get("root_scope_native_id") or ""))
    except ValueError as e:
        raise ScopeError(f"root scope: {e}") from None
    return {"provider": provider, "environment": env, "auth_method": method,
            "credential_class": cls, "credential_ref": ref, "trust_binding_json": trust_json,
            "root_scope_uid": root, "display_name": str(body.get("display_name") or "")[:200]}


def check_filter(provider: Optional[str] = None, environment: Optional[str] = None) -> None:
    """Refuse a list filter that names no provider or environment this hub knows.

    A typo must be a 400, not an empty list: ``?provider=azur`` answering ``[]`` reads as
    "nothing is connected", the false-clean the rest of the product is built to refuse."""
    if provider is not None and provider not in cnapp_ref.PROVIDERS:
        raise ScopeError(f"provider must be one of {list(cnapp_ref.PROVIDERS)}")
    if environment is None:
        return
    known = (ENVIRONMENTS.get(provider, ()) if provider is not None
             else {e for envs in ENVIRONMENTS.values() for e in envs})
    if environment not in known:
        where = f"{provider} environment" if provider is not None else "environment"
        raise ScopeError(f"{where} must be one of {sorted(known)}")


def connection_warnings(record: dict) -> List[str]:
    """Non-fatal problems to show at the moment of saving (the cnapp_application pattern)."""
    out = []
    cls = AUTH_METHODS.get(record.get("provider"), {}).get(record.get("auth_method"))
    if cls == "shared_secret":
        out.append(f"{record['auth_method']} is a long-lived shared secret. This connection "
                   f"will be rated DEGRADED until it moves to a keyless method")
    if not record.get("display_name"):
        out.append("no display_name: the console will show the raw scope id")
    return out


#: A label on a scope: letters, digits and ``. _ : / = -``, 1 to 63 characters, so
#: ``env=prod`` and ``team/payments`` both work and nothing needs escaping anywhere.
TAG = re.compile(r"^[A-Za-z0-9._:/=-]{1,63}$")
MAX_TAGS = 20


class ScopeTags:
    """An operator's labels on any scope, an AWS account included (schema v53). The
    caller checks the scope is visible; this store only validates and keeps the labels."""

    def __init__(self, backend, now=None):
        self._be = backend
        self._now = now or (lambda: int(time.time()))

    @staticmethod
    def check(tags) -> List[str]:
        """The labels as stored (deduplicated, sorted), or ScopeError naming the bad one."""
        if not isinstance(tags, (list, tuple)):
            raise ScopeError("tags must be a list")
        out = sorted({str(t).strip() for t in tags if str(t).strip()})
        bad = [t for t in out if not TAG.match(t)]
        if bad:
            raise ScopeError(f"tag {bad[0]!r} is not 1 to 63 letters, digits or . _ : / = -")
        if len(out) > MAX_TAGS:
            raise ScopeError(f"a scope holds at most {MAX_TAGS} tags, not {len(out)}")
        return out

    def tags(self, scope_uid: str) -> List[str]:
        return [dict(r)["tag"] for r in self._be.query_all(
            "SELECT tag FROM scope_tags WHERE scope_uid = ? ORDER BY tag", (scope_uid,))]

    def tags_for(self, scope_uids) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {u: [] for u in scope_uids}
        for u in out:
            out[u] = self.tags(u)
        return out

    def set_tags(self, scope_uid: str, tags, *, updated_by: str = "",
                 now: Optional[int] = None) -> List[str]:
        """Replace the scope's labels with ``tags``; an empty list removes them all."""
        clean = self.check(tags)
        ts = self._now() if now is None else int(now)
        with self._be.transaction():
            self._be.execute("DELETE FROM scope_tags WHERE scope_uid = ?", (scope_uid,))
            for t in clean:
                self._be.execute(
                    "INSERT INTO scope_tags(scope_uid, tag, created_by, created_at) "
                    "VALUES(?,?,?,?)", (scope_uid, t, updated_by or "", ts))
        return clean


class ScopeStore:
    """Connections and non-AWS scopes over the shared backend (the ApplicationStore
    pattern: an injected backend, explicit workspace on every call)."""

    def __init__(self, backend, *, resolvable_schemes: Tuple[str, ...], now=None,
                 id_gen=None) -> None:
        """``resolvable_schemes`` is required: it is what this deployment's secret
        backend can resolve (``cnapp_secrets.resolvable_schemes()``), and a default
        would let a new caller store refs nothing can read."""
        self._be = backend
        self._schemes = tuple(resolvable_schemes)
        self._now = now or (lambda: int(time.time()))
        self._id_gen = id_gen or (lambda: "conn-" + uuid.uuid4().hex[:12])

    # ── connections ─────────────────────────────────────────────────────────
    def create_connection(self, workspace_id: str, body: dict, *,
                          created_by: str = "") -> dict:
        """Create a connection and its root scope, bound to ``workspace_id``, atomically."""
        rec = _validate_connection(body, self._schemes)
        if self.get_scope(rec["root_scope_uid"]) is not None:
            raise ScopeConflict(f"scope {rec['root_scope_uid']} is already connected")
        conn_id = self._id_gen()
        if not _CONNECTION_ID.match(conn_id):
            raise ScopeError(f"generated connection id {conn_id!r} is malformed")
        ref = cnapp_ref.parse_scope_uid(rec["root_scope_uid"])
        ts = self._now()
        with self._be.transaction():
            self._be.execute(
                "INSERT INTO cloud_connections(%s) VALUES(%s)"
                % (", ".join(CONN_COLS), ", ".join("?" * len(CONN_COLS))),
                (conn_id, workspace_id, rec["provider"], rec["environment"],
                 rec["root_scope_uid"], rec["display_name"], rec["auth_method"],
                 rec["credential_ref"], rec["trust_binding_json"], "pending", "unknown",
                 None, created_by, ts, ts))
            self._insert_scope(rec["root_scope_uid"], ref, parent_uid=None,
                               connection_id=conn_id, display_name=rec["display_name"],
                               lifecycle="in_scope", ts=ts)
            self._be.execute(
                "INSERT INTO workspace_scopes(scope_uid, workspace_id, created_at) "
                "VALUES(?,?,?)", (rec["root_scope_uid"], workspace_id, ts))
            self._event(conn_id, ts, None, "pending", None, "unknown", "connection created")
        return self.get_connection(workspace_id, conn_id)

    # ── onboarding claims (v60, hub/cnapp_service_claims.py) ─────────────────
    def check_connection(self, body: dict) -> dict:
        """Validate a connection body without storing it, and return the record
        ``create_connection`` would store (its ``root_scope_uid`` included). ScopeError
        for anything the caller can fix."""
        return _validate_connection(body, self._schemes)

    def root_connection(self, root_scope_uid: str) -> Optional[dict]:
        """The connection ROOTED at this scope, credential reference and workspace
        included, or None (also for a scope that was only discovered under a root)."""
        r = self._be.query_one("SELECT %s FROM cloud_connections WHERE root_scope_uid = ?"
                               % ", ".join(CONN_COLS), (root_scope_uid,))
        return dict(r) if r else None

    def descendants(self, scope_uid: str) -> List[str]:
        """The scope and everything recorded under it, nearest first."""
        return [dict(r)["descendant_uid"] for r in self._be.query_all(
            "SELECT descendant_uid FROM scope_closure WHERE ancestor_uid = ? "
            "ORDER BY depth, descendant_uid", (scope_uid,))]

    def pending_view(self, workspace_id: str, rec: dict, *, created_by: str = "",
                     at: Optional[int] = None) -> dict:
        """A validated connection body in the shape of a stored connection, for a claim
        that has no connection yet (another workspace holds the scope's record)."""
        ts = self._now() if at is None else int(at)
        return self._conn_row({
            "connection_id": None, "workspace_id": workspace_id,
            "provider": rec["provider"], "environment": rec["environment"],
            "root_scope_uid": rec["root_scope_uid"], "display_name": rec["display_name"],
            "auth_method": rec["auth_method"], "credential_ref": rec["credential_ref"],
            "trust_binding_json": rec["trust_binding_json"], "status": "pending",
            "health": "unknown", "health_detail": None, "created_by": created_by,
            "created_at": ts, "updated_at": ts})

    def replace_connection(self, connection_id: str, workspace_id: str, rec: dict, *,
                           created_by: str = "", status: str = "pending",
                           health: str = "unknown", detail: Optional[str] = None,
                           now: Optional[int] = None) -> dict:
        """Rewrite a connection from another claim's record and bind it, with its root
        scope, to ``workspace_id``: what a workspace that validated a scope does to the
        connection of a holder that never did, and what a workspace does to its own
        connection when it claims a scope again after releasing it.

        The connection's schedules, labels, queued and past scan jobs and history are
        the earlier claim's, so they go; the scopes recorded under the root are facts
        about the cloud and stay. ``rec`` is ``check_connection``'s record."""
        if status not in CONNECTION_STATUS or health not in CONNECTION_HEALTH:
            raise ScopeError("unknown connection status or health")
        ts = self._now() if now is None else int(now)
        with self._be.transaction():
            before = self._be.query_one(
                "SELECT root_scope_uid FROM cloud_connections WHERE connection_id = ?",
                (connection_id,))
            if before is None:
                raise ScopeError(f"connection {connection_id} does not exist")
            root = dict(before)["root_scope_uid"]
            self._be.execute(
                "UPDATE cloud_connections SET workspace_id = ?, environment = ?, "
                "display_name = ?, auth_method = ?, credential_ref = ?, "
                "trust_binding_json = ?, status = ?, health = ?, health_detail = ?, "
                "created_by = ?, created_at = ?, updated_at = ? WHERE connection_id = ?",
                (workspace_id, rec["environment"], rec["display_name"], rec["auth_method"],
                 rec["credential_ref"], rec["trust_binding_json"], status, health,
                 (detail or "")[:500] or None, created_by, ts, ts, connection_id))
            self._be.execute("UPDATE workspace_scopes SET workspace_id = ?, created_at = ? "
                             "WHERE scope_uid = ?", (workspace_id, ts, root))
            self._be.execute("UPDATE scopes SET display_name = ?, updated_at = ? "
                             "WHERE scope_uid = ?", (rec["display_name"][:200], ts, root))
            for uid in self.descendants(root):
                for table in ("scope_schedules", "scope_tags", "scope_jobs"):
                    self._be.execute(f"DELETE FROM {table} WHERE scope_uid = ?", (uid,))
            self._be.execute("DELETE FROM connection_events WHERE connection_id = ?",
                             (connection_id,))
            self._event(connection_id, ts, None, status, None, health,
                        "connection claimed by its workspace")
        return self.get_connection(workspace_id, connection_id)

    # ── history (v54) ───────────────────────────────────────────────────────
    def _event(self, connection_id, at, status_from, status_to, health_from, health_to,
               detail) -> None:
        self._be.execute(
            "INSERT INTO connection_events(connection_id, at, status_from, status_to, "
            "health_from, health_to, detail) VALUES(?,?,?,?,?,?,?)",
            (connection_id, int(at), status_from, status_to, health_from, health_to,
             (detail or "")[:500] or None))

    def history(self, connection_id: str, limit: int = 200) -> List[dict]:
        """The connection's status and health changes, newest first."""
        return [dict(r) for r in self._be.query_all(
            "SELECT at, status_from, status_to, health_from, health_to, detail "
            "FROM connection_events WHERE connection_id = ? ORDER BY at DESC, id DESC "
            "LIMIT ?", (connection_id, int(limit)))]

    def history_total(self, connection_id: str) -> int:
        r = self._be.query_one("SELECT COUNT(*) AS n FROM connection_events WHERE "
                               "connection_id = ?", (connection_id,))
        return int(dict(r)["n"]) if r else 0

    def credential_ref_used_elsewhere(self, workspace_id: str, ref: str) -> bool:
        """Does a connection of ANOTHER workspace already use this secret? A secret one
        tenant connected with is that tenant's; a second workspace naming it would scan
        as the first. Compared by secret name, not by the reference's text, so a second
        spelling of the same name does not get through (review 2026-11-22 follow-up)."""
        from hub import cnapp_secrets
        want = cnapp_secrets.name_key(str(ref).split("://", 1)[-1])
        rows = self._be.query_all(
            "SELECT credential_ref FROM cloud_connections WHERE workspace_id <> ? "
            "AND credential_ref IS NOT NULL", (workspace_id,))
        return any(cnapp_secrets.name_key(str(dict(r)["credential_ref"]).split("://", 1)[-1])
                   == want for r in rows)

    def list_connections(self, workspace_id: Optional[str], *, provider: Optional[str] = None,
                         environment: Optional[str] = None) -> List[dict]:
        sql = "SELECT %s FROM cloud_connections" % ", ".join(CONN_COLS)
        where, args = [], []
        for col, val in (("workspace_id", workspace_id), ("provider", provider),
                         ("environment", environment)):
            if val is not None:
                where.append(f"{col} = ?")
                args.append(val)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY created_at, connection_id"
        return [self._conn_row(dict(r)) for r in self._be.query_all(sql, args)]

    def get_connection(self, workspace_id: Optional[str], connection_id: str) -> Optional[dict]:
        sql = "SELECT %s FROM cloud_connections WHERE connection_id = ?" % ", ".join(CONN_COLS)
        args: list = [connection_id]
        if workspace_id is not None:
            sql += " AND workspace_id = ?"
            args.append(workspace_id)
        rows = self._be.query_all(sql, args)
        return self._conn_row(dict(rows[0])) if rows else None

    # ── scopes ──────────────────────────────────────────────────────────────
    def add_child_scope(self, parent_uid: str, kind: str, native_id: str, *,
                        display_name: str = "", lifecycle: str = "discovered") -> dict:
        """Record a scope found under ``parent_uid`` (provider discovery calls this as it
        walks a management group / folder / compartment tree). It inherits the parent's
        connection, and its workspace through the closure."""
        parent = self.get_scope(parent_uid)
        if parent is None:
            raise ScopeError(f"parent scope {parent_uid} does not exist")
        if lifecycle not in LIFECYCLES:
            raise ScopeError(f"lifecycle must be one of {LIFECYCLES}")
        try:
            uid = cnapp_ref.scope_uid(parent["provider"], kind, native_id)
        except ValueError as e:
            raise ScopeError(str(e)) from None
        if self.get_scope(uid) is not None:
            raise ScopeConflict(f"scope {uid} already exists")
        with self._be.transaction():
            self._insert_scope(uid, cnapp_ref.parse_scope_uid(uid), parent_uid=parent_uid,
                               connection_id=parent["connection_id"],
                               display_name=display_name, lifecycle=lifecycle,
                               ts=self._now())
        return self.get_scope(uid)

    def _insert_scope(self, uid, ref, *, parent_uid, connection_id, display_name,
                      lifecycle, ts) -> None:
        self._be.execute(
            "INSERT INTO scopes(%s) VALUES(%s)"
            % (", ".join(SCOPE_COLS), ", ".join("?" * len(SCOPE_COLS))),
            (uid, ref.provider, ref.kind, ref.native_id, parent_uid, connection_id,
             display_name[:200], lifecycle, 1, ts, ts))
        # closure: the scope is its own ancestor at depth 0, and inherits every ancestor
        # of its parent one level deeper.
        self._be.execute("INSERT INTO scope_closure(ancestor_uid, descendant_uid, depth) "
                         "VALUES(?,?,0)", (uid, uid))
        if parent_uid is not None:
            for a in self._be.query_all(
                    "SELECT ancestor_uid, depth FROM scope_closure WHERE descendant_uid = ?",
                    (parent_uid,)):
                a = dict(a)
                self._be.execute("INSERT INTO scope_closure(ancestor_uid, descendant_uid, "
                                 "depth) VALUES(?,?,?)", (a["ancestor_uid"], uid, a["depth"] + 1))

    def get_scope(self, scope_uid: str) -> Optional[dict]:
        rows = self._be.query_all("SELECT %s FROM scopes WHERE scope_uid = ?"
                                  % ", ".join(SCOPE_COLS), (scope_uid,))
        return self._scope_row(dict(rows[0])) if rows else None

    def ancestors(self, scope_uid: str) -> List[str]:
        """The scope and every ancestor, nearest first."""
        return [dict(r)["ancestor_uid"] for r in self._be.query_all(
            "SELECT ancestor_uid FROM scope_closure WHERE descendant_uid = ? ORDER BY depth",
            (scope_uid,))]

    def workspace_of_scope(self, scope_uid: str) -> Optional[str]:
        """The workspace of the nearest bound ancestor (the scope itself included)."""
        for uid in self.ancestors(scope_uid):
            r = self._be.query_one("SELECT workspace_id FROM workspace_scopes WHERE "
                                   "scope_uid = ?", (uid,))
            if r:
                return dict(r)["workspace_id"]
        return None

    def list_scopes(self, workspace_id: Optional[str]) -> List[dict]:
        """Every non-AWS scope visible in ``workspace_id`` (all of them when None)."""
        rows = [self._scope_row(dict(r)) for r in self._be.query_all(
            "SELECT %s FROM scopes ORDER BY scope_uid" % ", ".join(SCOPE_COLS))]
        if workspace_id is None:
            return rows
        return [r for r in rows if self.workspace_of_scope(r["scope_uid"]) == workspace_id]

    # ── what the worker needs from a connection ──────────────────────────────
    def connection_for_scan(self, connection_id: str) -> Optional[dict]:
        """The connection WITH its credential_ref, for the worker opening a session. The
        API's reads mask the ref (``_conn_row``); this is the one place it is returned,
        and its caller resolves it and drops it."""
        r = self._be.query_one("SELECT %s FROM cloud_connections WHERE connection_id = ?"
                               % ", ".join(CONN_COLS), (connection_id,))
        if r is None:
            return None
        r = dict(r)
        r["trust_binding"] = json.loads(r.pop("trust_binding_json") or "{}")
        return r

    def set_connection_health(self, connection_id: str, *, health: str,
                              detail: Optional[str] = None, status: Optional[str] = None,
                              now: Optional[int] = None) -> None:
        """Record what a scan learned about the connection. ``status`` changes only when
        the scan proved something about the trust itself (it worked, or it reached the
        wrong tenant); a throttle or a network failure changes ``health`` alone."""
        if health not in CONNECTION_HEALTH:
            raise ScopeError(f"health must be one of {CONNECTION_HEALTH}")
        if status is not None and status not in CONNECTION_STATUS:
            raise ScopeError(f"status must be one of {CONNECTION_STATUS}")
        ts = self._now() if now is None else int(now)
        sets, args = ["health = ?", "health_detail = ?", "updated_at = ?"], \
            [health, (detail or "")[:500] or None, ts]
        if status is not None:
            sets.append("status = ?")
            args.append(status)
        with self._be.transaction():
            before = self._be.query_one(
                "SELECT status, health FROM cloud_connections WHERE connection_id = ?",
                (connection_id,))
            self._be.execute("UPDATE cloud_connections SET %s WHERE connection_id = ?"
                             % ", ".join(sets), (*args, connection_id))
            if before is not None:
                b = dict(before)
                to_status = status if status is not None else b["status"]
                # a record only when something changed: a healthy scan every hour is
                # not history, an unreachable cluster is
                if (to_status, health) != (b["status"], b["health"]):
                    self._event(connection_id, ts, b["status"], to_status, b["health"],
                                health, detail)

    # ── scan jobs for a scope (v28) ──────────────────────────────────────────
    def enqueue_scan(self, scope_uid: str, job_id: str, *, requested_by: str = "",
                     now: Optional[int] = None) -> dict:
        """Queue a scan of ``scope_uid``. One queued or running scan per scope: asking
        again while one is outstanding returns that one rather than queueing a second.

        The read below is only the fast path. On a pooled Postgres two requests both
        read "nothing outstanding" and both inserted, so the guarantee is the v32 partial
        unique index on ``scope_jobs(scope_uid)``: the losing insert does nothing and the
        outstanding scan is returned (review R-31)."""
        ts = self._now() if now is None else int(now)
        outstanding_sql = ("SELECT job_id FROM scope_jobs WHERE scope_uid = ? AND status IN "
                           "('queued','running') ORDER BY queued_at DESC, job_id LIMIT 1")
        with self._be.transaction():
            outstanding = self._be.query_one(outstanding_sql, (scope_uid,))
            if outstanding:
                return self.get_scan(dict(outstanding)["job_id"])
            if self.get_scope(scope_uid) is None:
                raise ScopeError(f"scope {scope_uid} does not exist")
            res = self._be.execute(
                "INSERT INTO scope_jobs(job_id, scope_uid, status, requested_by, queued_at) "
                "VALUES(?,?,'queued',?,?) ON CONFLICT DO NOTHING",
                (job_id, scope_uid, requested_by or None, ts))
            if res.rowcount != 1:
                outstanding = self._be.query_one(outstanding_sql, (scope_uid,))
                if outstanding:
                    return self.get_scan(dict(outstanding)["job_id"])
                raise ScopeError(f"scan job id {job_id} is already used")
        return self.get_scan(job_id)

    def get_scan(self, job_id: str) -> Optional[dict]:
        r = self._be.query_one("SELECT %s FROM scope_jobs WHERE job_id = ?"
                               % ", ".join(SCAN_COLS), (job_id,))
        return dict(r) if r else None

    def list_scans(self, scope_uid: str, limit: int = 50) -> List[dict]:
        """A scope's scans, newest first."""
        return [dict(r) for r in self._be.query_all(
            "SELECT %s FROM scope_jobs WHERE scope_uid = ? ORDER BY queued_at DESC, job_id "
            "LIMIT ?" % ", ".join(SCAN_COLS), (scope_uid, int(limit)))]

    def claim_next_scan(self, now: int) -> Optional[dict]:
        """Take one queued scope scan, atomically (``cnapp_registry.claim_next``)."""
        from hub.cnapp_registry import claim_next
        job_id = claim_next(self._be, "scope_jobs", now)
        return self.get_scan(job_id) if job_id else None

    def heartbeat_scan(self, job_id: str, now: int) -> bool:
        from hub.cnapp_registry import heartbeat_job
        return heartbeat_job(self._be, "scope_jobs", job_id, now)

    def reap_stale_scans(self, now: int, lease: Optional[int] = None) -> List[str]:
        from hub.cnapp_registry import LEASE_SECONDS, reap_stale
        return reap_stale(self._be, "scope_jobs", now,
                          LEASE_SECONDS if lease is None else lease)

    def finish_scan(self, job_id: str, status: str, *, now: int, findings_count: int = 0,
                    error: Optional[str] = None) -> Optional[dict]:
        """Record a scan's terminal state. Only a RUNNING scan is finished, so a worker
        whose lease the reaper already failed cannot overwrite that verdict."""
        if status not in ("done", "error"):
            raise ScopeError("a scan finishes as done or error")
        self._be.execute(
            "UPDATE scope_jobs SET status = ?, finished_at = ?, findings_count = ?, error = ? "
            "WHERE job_id = ? AND status = 'running'",
            (status, int(now), int(findings_count or 0), (error or "")[:500] or None, job_id))
        return self.get_scan(job_id)

    # ── scheduled scans (v52) ───────────────────────────────────────────────
    def set_scan_schedule(self, scope_uid: str, schedule: Optional[str], *,
                          updated_by: str = "", now: Optional[int] = None) -> str:
        """Set a scope's cadence (off | hourly | daily | weekly | interval:<seconds>), the
        grammar of an AWS account's. A bad value is refused, never stored: a malformed
        cadence would otherwise read as scheduled and never scan. ``off`` removes the row,
        so a scope with no row and one switched off read the same."""
        from hub.cnapp_validate import scan_interval
        if self.get_scope(scope_uid) is None:
            raise ScopeError(f"scope {scope_uid} does not exist")
        value = schedule or "off"
        try:
            scan_interval(value)
        except ValueError as e:
            raise ScopeError(str(e)) from None
        ts = self._now() if now is None else int(now)
        with self._be.transaction():
            # DELETE then INSERT: on Postgres two concurrent calls both deleted and the
            # second INSERT failed on scope_schedules_pkey (a 500). One at a time per scope.
            self._be.lock_key("scope-schedule:" + scope_uid)
            self._be.execute("DELETE FROM scope_schedules WHERE scope_uid = ?", (scope_uid,))
            if value != "off":
                self._be.execute(
                    "INSERT INTO scope_schedules(scope_uid, scan_schedule, updated_by, "
                    "updated_at) VALUES(?,?,?,?)", (scope_uid, value, updated_by or "", ts))
        return value

    def scan_schedule(self, scope_uid: str) -> str:
        r = self._be.query_one("SELECT scan_schedule FROM scope_schedules WHERE scope_uid = ?",
                               (scope_uid,))
        return dict(r)["scan_schedule"] if r else "off"

    def schedule_state(self, scope_uid: str, now: int) -> Optional[dict]:
        """Where a scope's schedule stands: its cadence, when it is next due, and, when
        the scheduler will not queue it, why. ``held`` is a sentence for the console,
        never a bare flag, because a schedule that silently does nothing reads as a
        scope that is being watched."""
        from hub.cnapp_validate import scan_interval
        scope = self.get_scope(scope_uid)
        if scope is None:
            return None
        cadence = self.scan_schedule(scope_uid)
        conn = self._be.query_one(
            "SELECT status, health FROM cloud_connections WHERE connection_id = ?",
            (scope["connection_id"],))
        conn = dict(conn) if conn else {}
        last = self._be.query_one(
            "SELECT MAX(queued_at) AS at FROM scope_jobs WHERE scope_uid = ?", (scope_uid,))
        last_at = dict(last)["at"] if last else None
        done = self._be.query_one(
            "SELECT MAX(finished_at) AS at FROM scope_jobs WHERE scope_uid = ? AND "
            "status = 'done'", (scope_uid,))
        outstanding = self._be.query_one(
            "SELECT job_id FROM scope_jobs WHERE scope_uid = ? AND status IN "
            "('queued','running') LIMIT 1", (scope_uid,))
        interval = scan_interval(cadence) if cadence != "off" else None
        held = None
        if interval is None:
            held = "scanned on demand only: no cadence is set"
        elif scope["lifecycle"] != "in_scope":
            held = (f"the scope is {scope['lifecycle']}, so it is not scanned on a "
                    "schedule")
        elif conn.get("status") != "active":
            held = {"pending": "the connection has not been validated yet, so scheduled "
                               "scans wait until it is",
                    "denied": "the connection was denied: the credential reached a "
                              "different tenant, so scheduled scans are stopped",
                    "disabled": "the connection is disabled, so scheduled scans are "
                                "stopped"}.get(conn.get("status"),
                                               "the connection is not active")
        elif conn.get("health") == "unauthorized":
            held = ("the connection's credential was refused, so scheduled scans wait "
                    "until it is validated again")
        elif outstanding:
            held = "a scan is already queued or running"
        next_due = None
        if interval is not None and held is None:
            next_due = int(now) if last_at is None else max(int(now), int(last_at) + interval)
        return {"scope_uid": scope_uid, "scan_schedule": cadence,
                "last_queued_at": last_at,
                "last_scan_at": dict(done)["at"] if done else None,
                "next_due_at": next_due, "held": held}

    def scans_due(self, now: int, *, workspace_id: Optional[str] = None) -> List[str]:
        """Scopes whose cadence has elapsed since their last scan was QUEUED: in scope,
        on an active connection whose credential was not refused, with nothing queued or
        running. Measured from the last queueing, not the last success, so a scope whose
        scans fail is tried once per interval, never every tick. The NOT EXISTS only
        filters; the v32 index is what refuses a second outstanding scan (R-31)."""
        from hub.cnapp_validate import scan_interval
        rows = self._be.query_all(
            "SELECT ss.scope_uid, ss.scan_schedule, "
            "  (SELECT MAX(j.queued_at) FROM scope_jobs j WHERE j.scope_uid = ss.scope_uid)"
            "  AS last_at "
            "FROM scope_schedules ss "
            "JOIN scopes s ON s.scope_uid = ss.scope_uid "
            "JOIN cloud_connections c ON c.connection_id = s.connection_id "
            "WHERE s.lifecycle = 'in_scope' AND c.status = 'active' "
            "  AND c.health != 'unauthorized' "
            "  AND NOT EXISTS (SELECT 1 FROM scope_jobs j WHERE j.scope_uid = ss.scope_uid "
            "                  AND j.status IN ('queued','running')) "
            "ORDER BY ss.scope_uid")
        out = []
        for r in rows:
            r = dict(r)
            try:
                iv = scan_interval(r["scan_schedule"])
            except ValueError:
                continue                              # never stored, but never a scan
            if iv is None:
                continue
            if workspace_id is not None and self.workspace_of_scope(r["scope_uid"]) != workspace_id:
                continue
            if r["last_at"] is None or int(r["last_at"]) + iv <= int(now):
                out.append(r["scope_uid"])
        return out

    # ── rows ────────────────────────────────────────────────────────────────
    @staticmethod
    def _conn_row(r: dict) -> dict:
        r = dict(r)
        r["trust_binding"] = json.loads(r.pop("trust_binding_json") or "{}")
        # the ref is not a secret, but it is an address into the secret store; the API
        # says whether one is set rather than where it points (the _mask_account rule).
        r["credential_configured"] = bool(r.pop("credential_ref"))
        r["credential_class"] = AUTH_METHODS.get(r["provider"], {}).get(r["auth_method"])
        return r

    @staticmethod
    def _scope_row(r: dict) -> dict:
        r = dict(r)
        r["billable"] = bool(r["billable"])
        return r
