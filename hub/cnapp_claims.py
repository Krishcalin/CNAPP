#!/usr/bin/env python3
"""cnapp_claims.py: who has claimed an account id or a root scope uid, and whether the
claim was proved (adversarial review 2026-11-22, A-6; decided 2026-11-29; schema v60).

THE PROBLEM. Onboarding bound an AWS account id, or another cloud's root scope uid, to
the first workspace that named it. Naming an id proves nothing, so a tenant could take an
id it does not control and keep its real owner out, and nothing ever gave an id back.

THE RULE NOW
------------
* A claim made at onboarding is ``pending`` until the connection VALIDATES: the hub
  assumes the role, or reads the scope, with the trust the customer deployed.
* Only a ``validated`` claim keeps another workspace out. A pending claim does not: a
  second workspace may onboard the same id, gets its own claim with its own secret, and
  whichever validates first owns the id. The others end ``refused``, with the reason.
* A pending claim that does not validate ``expires`` (``MONITORCLOUD_CLAIM_TTL_HOURS``,
  default 168). An expired claim cannot be validated; onboarding again renews it.
* The owning workspace can ``release`` a claim, pending or validated.

WHAT THIS STORE IS, AND IS NOT. It records claims and enforces the two uniqueness rules
(one validated claim per id; one live claim per workspace and id) in the database. It
does not know what an account or a connection is: ``cnapp_service_claims`` decides who
currently HOLDS an id's records and moves them when another workspace proves control.

``material`` is what a claim that does not hold the id's records needs in order to
validate later. It holds secret REFERENCES and non-secret configuration, never a value,
and it is never returned by ``view``.
"""
from __future__ import annotations

import json
import time
import uuid
from typing import List, Optional

from store.cnapp_backend import CLAIM_TTL_DEFAULT_HOURS

PENDING, VALIDATED, REFUSED, EXPIRED, RELEASED = (
    "pending", "validated", "refused", "expired", "released")
STATUSES = (PENDING, VALIDATED, REFUSED, EXPIRED, RELEASED)
#: The statuses a claim can still act from.
LIVE = (PENDING, VALIDATED)

EXPIRED_REASON = ("the claim was not validated before it expired. Start onboarding again "
                  "to renew it")
RELEASED_REASON = "released by its workspace"

COLS = ("claim_id", "subject", "provider", "workspace_id", "status", "reason",
        "expires_at", "material_json", "created_by", "created_at", "updated_at",
        "validated_at")


def noun(provider: str) -> str:
    """What the subject is, for a sentence: an AWS account, or another cloud's scope."""
    return "account" if provider == "aws" else "scope"


def lost_reason(provider: str) -> str:
    return (f"another workspace proved control of this {noun(provider)} first, so this "
            f"claim was refused")


class ClaimError(ValueError):
    """A claim that cannot do what was asked. The message is meant for the operator."""


class ClaimConflict(ClaimError):
    """Another workspace's validated claim holds the id. Never names that workspace."""


class ClaimStore:
    """Onboarding claims over the shared backend (the ScopeStore pattern: an injected
    backend, an injected clock, an explicit workspace on every call)."""

    def __init__(self, backend, *, ttl: Optional[int] = None, now=None, id_gen=None):
        self._be = backend
        self._ttl = int(ttl) if ttl is not None else CLAIM_TTL_DEFAULT_HOURS * 3600
        self._now = now or (lambda: int(time.time()))
        self._id_gen = id_gen or (lambda: "clm-" + uuid.uuid4().hex[:12])

    @property
    def ttl(self) -> int:
        return self._ttl

    # ── expiry ──────────────────────────────────────────────────────────────
    def expire_due(self, now: Optional[int] = None) -> int:
        """End every pending claim whose time has passed, and return how many. Called
        before every read and write here, so no caller ever acts on a claim that should
        have expired; the worker also calls it on each tick."""
        ts = int(self._now() if now is None else now)
        res = self._be.execute(
            "UPDATE onboarding_claims SET status = ?, reason = ?, updated_at = ? "
            "WHERE status = ? AND expires_at IS NOT NULL AND expires_at <= ?",
            (EXPIRED, EXPIRED_REASON, ts, PENDING, ts))
        return max(0, int(res.rowcount or 0))

    # ── reads ───────────────────────────────────────────────────────────────
    def _rows(self, where: str, args: tuple) -> List[dict]:
        self.expire_due()
        return [dict(r) for r in self._be.query_all(
            "SELECT %s FROM onboarding_claims WHERE %s ORDER BY created_at, claim_id"
            % (", ".join(COLS), where), args)]

    def get(self, claim_id: str, workspace_id: Optional[str] = None) -> Optional[dict]:
        """One claim; with ``workspace_id``, only when it is that workspace's."""
        rows = self._rows("claim_id = ?", (claim_id,))
        if not rows or (workspace_id is not None and rows[0]["workspace_id"] != workspace_id):
            return None
        return rows[0]

    def list(self, workspace_id: Optional[str]) -> List[dict]:
        """A workspace's claims, oldest first (every workspace's when None)."""
        if workspace_id is None:
            return self._rows("1 = 1", ())
        return self._rows("workspace_id = ?", (workspace_id,))

    def of(self, subject: str) -> List[dict]:
        return self._rows("subject = ?", (subject,))

    def live(self, subject: str, workspace_id: str) -> Optional[dict]:
        """The workspace's pending or validated claim on ``subject`` (at most one)."""
        rows = self._rows("subject = ? AND workspace_id = ? AND status IN (?, ?)",
                          (subject, workspace_id, PENDING, VALIDATED))
        return rows[0] if rows else None

    def latest(self, subject: str, workspace_id: str) -> Optional[dict]:
        """The workspace's most recent claim on ``subject``, whatever its status."""
        rows = self._rows("subject = ? AND workspace_id = ?", (subject, workspace_id))
        # Two rows can share a timestamp (an injected clock, or a release and a new claim
        # in one second), so the status breaks the tie: a live claim is the current one.
        rank = {VALIDATED: 5, PENDING: 4, RELEASED: 3, EXPIRED: 2, REFUSED: 1}
        return max(rows, key=lambda r: (rank.get(r["status"], 0) >= 4, r["updated_at"],
                                        r["created_at"], rank.get(r["status"], 0))
                   ) if rows else None

    def validated_owner(self, subject: str) -> Optional[str]:
        rows = self._rows("subject = ? AND status = ?", (subject, VALIDATED))
        return rows[0]["workspace_id"] if rows else None

    def ever_validated(self, subject: str, workspace_id: str) -> bool:
        """Has this workspace EVER proved control of ``subject``? True after a release
        too: what it scanned while it held the id is still stored under that id."""
        return bool(self._rows("subject = ? AND workspace_id = ? AND validated_at IS NOT NULL",
                               (subject, workspace_id)))

    @staticmethod
    def material(row: Optional[dict]) -> dict:
        try:
            out = json.loads((row or {}).get("material_json") or "{}")
        except (TypeError, ValueError):
            out = {}
        return out if isinstance(out, dict) else {}

    @staticmethod
    def view(row: dict, *, holder: Optional[bool] = None) -> dict:
        """A claim as the API answers it: never its material (secret references)."""
        out = {k: row[k] for k in COLS if k != "material_json"}
        connection_id = ClaimStore.material(row).get("connection_id")
        if connection_id:
            out["connection_id"] = connection_id
        if holder is not None:
            out["holder"] = bool(holder)
        return out

    # ── writes ──────────────────────────────────────────────────────────────
    def claim(self, subject: str, provider: str, workspace_id: str, *,
              material: Optional[dict] = None, created_by: str = "") -> dict:
        """The workspace's live claim on ``subject``: the one it has (a pending one's
        expiry is renewed and its material replaced when ``material`` is given), or a
        new pending one. ClaimConflict when another workspace's claim is validated."""
        if not subject or not workspace_id:
            raise ClaimError("a claim names a subject and a workspace")
        ts = int(self._now())
        with self._be.transaction():
            owner = self.validated_owner(subject)
            if owner is not None and owner != workspace_id:
                raise ClaimConflict(f"{noun(provider)} {subject} is already bound to "
                                    f"another workspace")
            mine = self.live(subject, workspace_id)
            if mine is not None:
                sets, args = ["updated_at = ?"], [ts]
                if mine["status"] == PENDING:
                    sets.append("expires_at = ?")
                    args.append(ts + self._ttl)
                if material is not None:
                    sets.append("material_json = ?")
                    args.append(json.dumps(material, sort_keys=True))
                self._be.execute("UPDATE onboarding_claims SET %s WHERE claim_id = ?"
                                 % ", ".join(sets), (*args, mine["claim_id"]))
                return self.get(mine["claim_id"])
            claim_id = self._id_gen()
            self._be.execute(
                "INSERT INTO onboarding_claims(%s) VALUES(%s)"
                % (", ".join(COLS), ", ".join("?" * len(COLS))),
                (claim_id, subject, provider, workspace_id, PENDING, None, ts + self._ttl,
                 json.dumps(material or {}, sort_keys=True), created_by or None, ts, ts,
                 None))
        return self.get(claim_id)

    def set_material(self, claim_id: str, material: dict) -> None:
        self._be.execute("UPDATE onboarding_claims SET material_json = ?, updated_at = ? "
                         "WHERE claim_id = ?",
                         (json.dumps(material or {}, sort_keys=True), int(self._now()), claim_id))

    def mark_validated(self, subject: str, provider: str, workspace_id: str) -> dict:
        """``workspace_id`` proved control of ``subject``. Its claim becomes validated
        (one is written when it had none), and every OTHER workspace's pending claim on
        the same subject ends refused with the reason, so none is left dangling.
        ClaimConflict when another workspace validated first: the unique index is the
        guard, and this reads it before writing so the message is a sentence."""
        ts = int(self._now())
        with self._be.serialized(), self._be.transaction():
            owner = self.validated_owner(subject)
            if owner is not None and owner != workspace_id:
                raise ClaimConflict(f"{noun(provider)} {subject} is already bound to "
                                    f"another workspace")
            mine = self.live(subject, workspace_id)
            if mine is None:
                claim_id = self._id_gen()
                self._be.execute(
                    "INSERT INTO onboarding_claims(%s) VALUES(%s)"
                    % (", ".join(COLS), ", ".join("?" * len(COLS))),
                    (claim_id, subject, provider, workspace_id, VALIDATED, None, None,
                     "{}", None, ts, ts, ts))
            else:
                claim_id = mine["claim_id"]
                if mine["status"] != VALIDATED:
                    self._be.execute(
                        "UPDATE onboarding_claims SET status = ?, reason = NULL, "
                        "expires_at = NULL, validated_at = ?, updated_at = ? "
                        "WHERE claim_id = ?", (VALIDATED, ts, ts, claim_id))
            self._be.execute(
                "UPDATE onboarding_claims SET status = ?, reason = ?, updated_at = ? "
                "WHERE subject = ? AND workspace_id <> ? AND status = ?",
                (REFUSED, lost_reason(provider), ts, subject, workspace_id, PENDING))
        return self.get(claim_id)

    def end(self, claim_id: str, status: str, reason: str) -> Optional[dict]:
        """End a live claim as released or refused, with the reason. A claim that has
        already ended is left as it is."""
        if status not in (RELEASED, REFUSED):
            raise ClaimError("a claim ends as released or refused")
        self._be.execute(
            "UPDATE onboarding_claims SET status = ?, reason = ?, expires_at = NULL, "
            "updated_at = ? WHERE claim_id = ? AND status IN (?, ?)",
            (status, (reason or "")[:500] or None, int(self._now()), claim_id,
             PENDING, VALIDATED))
        return self.get(claim_id)
