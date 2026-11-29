#!/usr/bin/env python3
"""cnapp_visibility.py — visibility groups inside a workspace (AccuKnox parity P0.4).

GROUPS CONTROL VISIBILITY, ROLES CONTROL ACTIONS
------------------------------------------------
A workspace member's ROLE says what they may do (auditor < ingest < analyst < admin,
``cnapp_workspace``). A visibility RESTRICTION says what they may see: a named set of
the workspace's accounts and scopes. A member with no restriction sees the whole
workspace, exactly as before this existed, so a deployment that never defines a group
behaves byte-for-byte as it did.

A group selects accounts and scopes by:

* ``members``        explicit AWS account ids and scope uids. A non-AWS scope uid
                     brings its descendants with it (a tenant brings its subscriptions),
                     through the scope closure the hub already keeps.
* ``account_globs``  ``fnmatch`` patterns over AWS account ids. A pattern must name at
                     least one literal digit outside a bracket, because one that does not
                     (``*``, ``????????????``, ``[0-9]*``) matches every account there is,
                     which is never what somebody typing a glob meant. Every AWS account is
                     the provider selector, said on purpose.
* ``providers``      every scope of a cloud (``aws``, ``azure``, ``gcp``, ...).

TAGS AND LABELS ARE DECLINED, NOT APPROXIMATED. The hub stores no tag or label on an
account or a scope: ``accounts`` holds an alias and an organisation id, ``scopes`` a kind
and a display name. A tag selector would match nothing, forever, and read as a group that
happened to be empty. ``validate_group`` refuses the key and says why
(``DECLINED_SELECTORS``); it can be built when the hub collects the data.

WHERE IT IS ENFORCED
--------------------
In the gates (``cnapp_api.account_gate`` / ``scope_gate``) and in the service's
enumerations (``PlatformService._ws_accounts`` / ``_ws_scopes``), never in a screen. A
probe outside the member's groups is the same 404 a cross-tenant probe gets. A view
computed over the visible subset carries ``Visibility.describe()``; a list route carries
the ``X-OverWatch-Visibility: restricted`` header, because a number computed over part of
a workspace must say so (the Phase II governance rule).

FAIL-CLOSED THROUGHOUT. A restriction naming a group that has since been deleted narrows
(the member sees less), never widens. A restriction with no groups left sees nothing.
The restriction is read on EVERY request, so removing or adding one takes effect on a
session that is already live.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

from engine import cnapp_ref

#: The response header a restricted member's every answer carries. A list route has no
#: field to say "this is a subset" in without changing its shape; the header is that field.
HEADER = "X-OverWatch-Visibility"
RESTRICTED = "restricted"

MAX_NAME = 80
MAX_DESCRIPTION = 500
MAX_MEMBERS = 500
MAX_GLOBS = 50
MAX_GROUPS_PER_RESTRICTION = 50
MAX_GROUPS_PER_WORKSPACE = 500

_GROUP_ID = re.compile(r"^vg-[0-9a-f]{12}$")
_GLOB = re.compile(r"^[0-9*?\[\]!\-]{1,64}$")
_PRINTABLE = re.compile(r"^[^\x00-\x1f\x7f]+$")
_ACCOUNT_ID = re.compile(r"(?<!\d)\d{12}(?!\d)")

#: Selector keys this hub has no data for, and why. A request naming one is refused rather
#: than stored as a selector that can never match anything.
DECLINED_SELECTORS = {
    "tags": ("the hub stores no tags on an AWS account or a scope. Accounts hold an alias "
             "and an organisation id. Scopes hold a kind and a display name. So a tag "
             "selector would match nothing"),
    "labels": ("the hub stores no labels on a Kubernetes cluster or any other scope, so a "
               "label selector would match nothing"),
}

#: The selector keys a group accepts.
SELECTORS = ("members", "account_globs", "providers")

NOTE = ("Computed over the accounts and scopes your visibility groups grant. The workspace "
        "may hold others. This is not a workspace total.")


class VisibilityError(ValueError):
    """A write the store refuses, with a message meant for the author."""


class VisibilityConflict(VisibilityError):
    """The write collides with an existing object (a duplicate name, a referenced group)."""


# ── validation ───────────────────────────────────────────────────────────────

def glob_problem(pattern) -> Optional[str]:
    """Why ``pattern`` is not an acceptable account-id glob, or None."""
    if not isinstance(pattern, str) or not _GLOB.match(pattern):
        return (f"account glob {pattern!r} may hold only digits and the glob characters "
                "* ? [ ] ! -")
    if not any(c in pattern for c in "*?["):
        return (f"account glob {pattern!r} has no wildcard: an exact account id belongs in "
                "members")
    if pattern.count("[") != pattern.count("]"):
        return f"account glob {pattern!r} has an unbalanced bracket"
    outside = re.sub(r"\[[^\]]*\]", "", pattern)
    if not re.search(r"\d", outside):
        return (f"account glob {pattern!r} matches every AWS account: name at least one "
                "literal digit, or select the provider 'aws' if every account is meant")
    return None


def _text(value, what: str, *, limit: int, required: bool) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise VisibilityError(f"{what} must be text")
    value = value.strip()
    if required and not value:
        raise VisibilityError(f"{what} is required")
    if len(value) > limit:
        raise VisibilityError(f"{what} is at most {limit} characters")
    if value and not _PRINTABLE.match(value):
        raise VisibilityError(f"{what} must be printable")
    return value


def _str_list(value, what: str, *, limit: int) -> List[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise VisibilityError(f"{what} must be a list of strings")
    out = sorted(dict.fromkeys(v.strip() for v in value if v.strip()))
    if len(out) > limit:
        raise VisibilityError(f"{what} holds at most {limit} entries")
    return out


def validate_group(body: dict, *, partial: bool = False) -> dict:
    """The stored shape of a group, or VisibilityError. ``partial`` validates an update:
    only the keys present are checked, and the caller merges them onto the existing row
    before ``check_selects_something``."""
    if not isinstance(body, dict):
        raise VisibilityError("a group is an object")
    for key, why in DECLINED_SELECTORS.items():
        if key in body:
            raise VisibilityError(f"the {key!r} selector is not supported: {why}")
    unknown = sorted(set(body) - {"name", "description", *SELECTORS})
    if unknown:
        raise VisibilityError(f"unknown field(s) {unknown}; a group takes name, description, "
                              f"and the selectors {list(SELECTORS)}")
    out: dict = {}
    if not partial or "name" in body:
        out["name"] = _text(body.get("name"), "name", limit=MAX_NAME, required=True)
    if not partial or "description" in body:
        out["description"] = _text(body.get("description"), "description",
                                   limit=MAX_DESCRIPTION, required=False)
    if not partial or "members" in body:
        members = _str_list(body.get("members"), "members", limit=MAX_MEMBERS)
        bad = [m for m in members if not cnapp_ref.is_scope_uid(m)]
        if bad:
            raise VisibilityError(f"members must be AWS account ids or scope uids: {bad[:5]}")
        out["members"] = members
    if not partial or "account_globs" in body:
        globs = _str_list(body.get("account_globs"), "account_globs", limit=MAX_GLOBS)
        for g in globs:
            problem = glob_problem(g)
            if problem:
                raise VisibilityError(problem)
        out["account_globs"] = globs
    if not partial or "providers" in body:
        providers = _str_list(body.get("providers"), "providers", limit=len(cnapp_ref.PROVIDERS))
        bad = [p for p in providers if p not in cnapp_ref.PROVIDERS]
        if bad:
            raise VisibilityError(f"providers must be among {list(cnapp_ref.PROVIDERS)}: {bad}")
        out["providers"] = providers
    if not partial:
        check_selects_something(out)
    return out


def check_selects_something(group: dict) -> None:
    if not (group.get("members") or group.get("account_globs") or group.get("providers")):
        raise VisibilityError("a group must select something: name members, account globs "
                              "or providers")


# ── the compiled view ────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Group:
    group_id: str
    workspace_id: str
    name: str
    members: FrozenSet[str]
    account_globs: Tuple[str, ...]
    providers: FrozenSet[str]

    def selects(self, uid: str, provider: str, ancestors: Sequence[str]) -> bool:
        if provider in self.providers or uid in self.members:
            return True
        if provider == "aws":
            return any(fnmatch.fnmatchcase(uid, g) for g in self.account_globs)
        # A scope uid in members brings its descendants: the tenant brings its
        # subscriptions. ``ancestors`` is the scope and every ancestor, nearest first.
        return any(a in self.members for a in ancestors)

    def definition(self) -> tuple:
        return (self.group_id, tuple(sorted(self.members)), tuple(self.account_globs),
                tuple(sorted(self.providers)))


def _no_ancestors(uid: str) -> Sequence[str]:
    return (uid,)


def _no_scopes() -> Iterable[Tuple[str, str]]:
    return ()


def _token_spans(text: str, tokens: Iterable[str]) -> List[Tuple[int, int]]:
    """Where each of ``tokens`` (lower-case) stands in ``text`` (lower-case) as a whole
    id: not run on from, or into, a letter or a digit. So a subscription GUID is found
    inside a resource path, a project id inside ``projects/<id>/...``, and ``my-app`` is
    not found inside ``my-application``."""
    spans = []
    for tok in tokens:
        start = text.find(tok)
        while start != -1:
            end = start + len(tok)
            if not ((start and text[start - 1].isalnum())
                    or (end < len(text) and text[end].isalnum())):
                spans.append((start, end))
            start = text.find(tok, start + 1)
    return spans


@dataclass(frozen=True)
class Visibility:
    """What one restricted member of one workspace may see. ``None`` in its place
    everywhere means unrestricted: the whole workspace."""
    workspace_id: str
    principal: str
    groups: Tuple[Group, ...]
    ancestors: Callable[[str], Sequence[str]] = field(default=_no_ancestors, compare=False,
                                                      repr=False, hash=False)
    #: The workspace's non-AWS scopes as ``(scope_uid, native_id)`` pairs, read from the
    #: scope store when a scrub first needs them. An AWS account id has one shape and is
    #: recognised in any text. A subscription id, a project id, a cluster uid or an OCID
    #: has no shape of its own, so the scrub must be TOLD which ones this workspace holds
    #: and the member cannot see (adversarial review 2026-11-22, A-4).
    scopes: Callable[[], Iterable[Tuple[str, str]]] = field(default=_no_scopes,
                                                            compare=False, repr=False,
                                                            hash=False)
    _memo: Dict[str, bool] = field(default_factory=dict, compare=False, repr=False,
                                   hash=False)
    _ids: Dict[str, Tuple[str, ...]] = field(default_factory=dict, compare=False,
                                             repr=False, hash=False)

    def sees(self, uid) -> bool:
        """Is ``uid`` (an AWS account id or a scope uid) inside this member's groups?
        Anything that is not a scope uid is outside: an unparseable id is never visible."""
        if not isinstance(uid, str) or not uid:
            return False
        hit = self._memo.get(uid)
        if hit is not None:
            return hit
        try:
            provider = cnapp_ref.provider_of_scope(uid)
        except ValueError:
            self._memo[uid] = False
            return False
        if provider == "aws":
            chain: Sequence[str] = (uid,)
        else:
            try:
                chain = tuple(self.ancestors(uid)) or (uid,)
            except Exception:                         # noqa: BLE001 - fail closed
                chain = (uid,)
        out = any(g.selects(uid, provider, chain) for g in self.groups)
        self._memo[uid] = out
        return out

    def keep(self, rows: Iterable[dict], key: str = "account_id") -> List[dict]:
        return [r for r in rows if self.sees(r.get(key))]

    def digest(self) -> str:
        """A stable digest of the definitions this view is computed from, for cache keys:
        two members with the same groups share a cached view; any edit to a group moves
        it. Never the bare workspace id, or a restricted member would be served the
        whole workspace's cached estate."""
        body = json.dumps([self.workspace_id, sorted(g.definition() for g in self.groups)],
                          separators=(",", ":"))
        return hashlib.sha256(body.encode("utf-8")).hexdigest()[:32]

    def describe(self) -> dict:
        """The block a view computed over this subset carries."""
        return {"restricted": True,
                "groups": [{"group_id": g.group_id, "name": g.name}
                           for g in sorted(self.groups, key=lambda g: (g.name, g.group_id))],
                "note": NOTE}

    def _scope_ids(self) -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
        """``(hidden, visible)``: the uids and native ids of this workspace's non-AWS
        scopes, lower-cased, split by whether the member sees the scope. Read once per
        request (a Visibility lives for one)."""
        if "hidden" not in self._ids:
            hidden, seen = set(), set()
            for uid, native in self.scopes():
                into = seen if self.sees(uid) else hidden
                into.update(str(x).lower() for x in (uid, native) if x)
            # An id a hidden and a visible scope both carry stays hidden.
            self._ids["visible"] = tuple(sorted(seen - hidden))
            self._ids["hidden"] = tuple(sorted(hidden))
        return self._ids["hidden"], self._ids["visible"]

    def names_hidden_scope(self, text: str) -> bool:
        """True when ``text`` names a non-AWS scope of this workspace the member cannot
        see, by its scope uid or by the native id the scope record holds (an Azure
        subscription or tenant id, a Google Cloud project, folder or organisation id, a
        cluster uid, an OCID). Matched whole and without regard to case. A hidden id that
        is only part of a VISIBLE scope's longer id (``my-app`` hidden, ``my-app-eu``
        visible) is not a mention of the hidden scope.

        FAIL CLOSED: when the scope store cannot be read, every string is treated as
        naming a hidden scope, so the scrub withholds rather than discloses."""
        if not text:
            return False
        try:
            hidden, seen = self._scope_ids()
        except Exception:                             # noqa: BLE001 - fail closed
            return True
        if not hidden:
            return False
        low = text.lower()
        spans = _token_spans(low, hidden)
        if not spans:
            return False
        cover = _token_spans(low, seen)
        return any(not any(cs <= s and e <= ce and (cs, ce) != (s, e) for cs, ce in cover)
                   for s, e in spans)

    def names_hidden_account(self, text: str) -> bool:
        """True when ``text`` (an ARN, a warning, a rule pattern) names an account or a
        scope this member cannot see: a 12-digit AWS account id, or a hidden non-AWS
        scope of the workspace (``names_hidden_scope``)."""
        text = text or ""
        return (any(not self.sees(m) for m in _ACCOUNT_ID.findall(text))
                or self.names_hidden_scope(text))

    def scrub(self, value):
        """``value`` (JSON-shaped configuration) with every string that names a hidden
        account dropped from its list, or blanked where it is a lone field. Used on
        workspace configuration a restricted member may read but that can name accounts
        (delivery connectors' rules and config)."""
        if isinstance(value, dict):
            return {k: self.scrub(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.scrub(v) for v in value
                    if not (isinstance(v, str) and self.names_hidden_account(v))]
        if isinstance(value, str) and self.names_hidden_account(value):
            return ""
        return value


def compile_group(row: dict) -> Group:
    return Group(group_id=row["group_id"], workspace_id=row["workspace_id"],
                 name=row.get("name") or "",
                 members=frozenset(row.get("members") or ()),
                 account_globs=tuple(row.get("account_globs") or ()),
                 providers=frozenset(row.get("providers") or ()))


def group_selects(row: dict, uid: str, ancestors: Callable[[str], Sequence[str]]) -> bool:
    """Does the stored group ``row`` select ``uid``? (The admin preview.)"""
    v = Visibility(row["workspace_id"], "", (compile_group(row),), ancestors=ancestors)
    return v.sees(uid)


def visibility_for_mappings(matching: Iterable[dict]) -> Dict[str, Optional[List[str]]]:
    """Single sign-on: the visibility each workspace's matching mappings grant.

    ``{workspace_id: None}`` is unrestricted, ``{workspace_id: [group ids]}`` restricted.
    THE MOST RESTRICTIVE ANSWER WINS. Any matching mapping that names groups restricts the
    person to the union of the groups every such mapping names; a matching mapping that
    names none adds no visibility of its own once another restricts. So an "everyone ->
    auditor" mapping can never quietly widen a "team-a -> analyst, groups [A]" mapping into
    the whole workspace, which is what a union would have done."""
    out: Dict[str, Optional[List[str]]] = {}
    seen: Dict[str, bool] = {}
    for m in matching:
        ws = m["workspace_id"]
        seen[ws] = True
        groups = list(m.get("group_ids") or ())
        if groups:
            out[ws] = sorted(set(out.get(ws) or []) | set(groups))
        else:
            out.setdefault(ws, None)
    return {ws: out.get(ws) for ws in seen}


# ── persistence ──────────────────────────────────────────────────────────────

_GROUP_COLS = ("group_id", "workspace_id", "name", "description", "members_json",
               "account_globs_json", "providers_json", "created_by", "created_at",
               "updated_at")


class VisibilityStore:
    """Groups, restrictions and the single sign-on mapping link, over the hub backend.
    Every method names its workspace: a group belongs to exactly one."""

    def __init__(self, backend, *, now=None, id_gen=None):
        self._be = backend
        self._now = now or (lambda: int(time.time()))
        self._id_gen = id_gen or (lambda: "vg-" + secrets.token_hex(6))

    # ── groups ───────────────────────────────────────────────────────────────
    @staticmethod
    def _row(r: dict) -> dict:
        r = dict(r)
        for col, key in (("members_json", "members"), ("account_globs_json", "account_globs"),
                         ("providers_json", "providers")):
            try:
                r[key] = json.loads(r.pop(col) or "[]")
            except (TypeError, ValueError):
                r[key] = []                       # an unreadable selector selects nothing
        return r

    def list_groups(self, workspace_id: str) -> List[dict]:
        return [self._row(dict(r)) for r in self._be.query_all(
            "SELECT %s FROM visibility_groups WHERE workspace_id=? ORDER BY name, group_id"
            % ", ".join(_GROUP_COLS), (workspace_id,))]

    def get_group(self, workspace_id: str, group_id: str) -> Optional[dict]:
        r = self._be.query_one(
            "SELECT %s FROM visibility_groups WHERE workspace_id=? AND group_id=?"
            % ", ".join(_GROUP_COLS), (workspace_id, group_id))
        return self._row(dict(r)) if r else None

    def _name_taken(self, workspace_id: str, name: str, exclude: Optional[str] = None) -> bool:
        r = self._be.query_one("SELECT group_id FROM visibility_groups WHERE workspace_id=? "
                               "AND name=?", (workspace_id, name))
        return r is not None and dict(r)["group_id"] != exclude

    def create_group(self, workspace_id: str, body: dict, *, created_by: str = "") -> dict:
        g = validate_group(body)
        if self._name_taken(workspace_id, g["name"]):
            raise VisibilityConflict(f"a group named {g['name']!r} already exists here")
        n = int(self._be.scalar("SELECT COUNT(*) FROM visibility_groups WHERE workspace_id=?",
                                (workspace_id,)) or 0)
        if n >= MAX_GROUPS_PER_WORKSPACE:
            raise VisibilityError(f"a workspace holds at most {MAX_GROUPS_PER_WORKSPACE} groups")
        gid = self._id_gen()
        if not _GROUP_ID.match(gid):
            raise VisibilityError(f"generated group id {gid!r} is malformed")
        now = int(self._now())
        self._be.execute(
            "INSERT INTO visibility_groups(%s) VALUES(%s)"
            % (", ".join(_GROUP_COLS), ", ".join("?" * len(_GROUP_COLS))),
            (gid, workspace_id, g["name"], g["description"], json.dumps(g["members"]),
             json.dumps(g["account_globs"]), json.dumps(g["providers"]), created_by or None,
             now, now))
        return self.get_group(workspace_id, gid)

    def update_group(self, workspace_id: str, group_id: str, body: dict) -> Optional[dict]:
        cur = self.get_group(workspace_id, group_id)
        if cur is None:
            return None
        patch = validate_group(body, partial=True)
        merged = {**cur, **patch}
        check_selects_something(merged)
        if self._name_taken(workspace_id, merged["name"], exclude=group_id):
            raise VisibilityConflict(f"a group named {merged['name']!r} already exists here")
        self._be.execute(
            "UPDATE visibility_groups SET name=?, description=?, members_json=?, "
            "account_globs_json=?, providers_json=?, updated_at=? "
            "WHERE workspace_id=? AND group_id=?",
            (merged["name"], merged["description"] or "", json.dumps(merged["members"]),
             json.dumps(merged["account_globs"]), json.dumps(merged["providers"]),
             int(self._now()), workspace_id, group_id))
        return self.get_group(workspace_id, group_id)

    def mappings_naming(self, group_id: str) -> int:
        return int(self._be.scalar(
            "SELECT COUNT(*) FROM sso_mapping_visibility WHERE group_id=?", (group_id,)) or 0)

    def delete_group(self, workspace_id: str, group_id: str) -> bool:
        """Delete a group. A member restricted to it STAYS restricted, to whatever groups
        remain (possibly none: then they see nothing). Deleting the group a restriction
        named must never hand that member the whole workspace. Refused while a single
        sign-on mapping names it, because the next sign-in would then grant a mapping
        with no groups, which is unrestricted."""
        if self.get_group(workspace_id, group_id) is None:
            return False
        n = self.mappings_naming(group_id)
        if n:
            raise VisibilityConflict(f"{n} single sign-on mapping(s) name this group; change "
                                     "or delete them first")
        with self._be.transaction():
            self._be.execute("DELETE FROM visibility_restriction_groups WHERE workspace_id=? "
                             "AND group_id=?", (workspace_id, group_id))
            self._be.execute("DELETE FROM visibility_groups WHERE workspace_id=? AND "
                             "group_id=?", (workspace_id, group_id))
        return True

    def known_group_ids(self, workspace_id: str, group_ids: Iterable[str]) -> List[str]:
        ids = sorted(set(group_ids))
        if not ids:
            return []
        rows = self._be.query_all(
            "SELECT group_id FROM visibility_groups WHERE workspace_id=? AND group_id IN (%s)"
            % ", ".join("?" * len(ids)), (workspace_id, *ids))
        return sorted(dict(r)["group_id"] for r in rows)

    def checked_group_ids(self, workspace_id: str, group_ids) -> List[str]:
        """``group_ids`` validated as groups of ``workspace_id``. A group of another
        workspace is reported exactly as an unknown one: a restriction can never reach
        across the workspace it belongs to."""
        if not isinstance(group_ids, list) or not all(isinstance(g, str) for g in group_ids):
            raise VisibilityError("group_ids must be a list of group ids")
        ids = sorted(set(group_ids))
        if len(ids) > MAX_GROUPS_PER_RESTRICTION:
            raise VisibilityError(f"name at most {MAX_GROUPS_PER_RESTRICTION} groups")
        unknown = sorted(set(ids) - set(self.known_group_ids(workspace_id, ids)))
        if unknown:
            raise VisibilityError(f"no such group in this workspace: {unknown}")
        return ids

    # ── restrictions ─────────────────────────────────────────────────────────
    def restriction(self, workspace_id: str, principal: str) -> Optional[dict]:
        r = self._be.query_one("SELECT * FROM visibility_restrictions WHERE workspace_id=? "
                               "AND principal=?", (workspace_id, principal))
        if r is None:
            return None
        out = dict(r)
        out["group_ids"] = [dict(x)["group_id"] for x in self._be.query_all(
            "SELECT group_id FROM visibility_restriction_groups WHERE workspace_id=? AND "
            "principal=? ORDER BY group_id", (workspace_id, principal))]
        return out

    def list_restrictions(self, workspace_id: str) -> List[dict]:
        names = [dict(r)["principal"] for r in self._be.query_all(
            "SELECT principal FROM visibility_restrictions WHERE workspace_id=? "
            "ORDER BY principal", (workspace_id,))]
        return [self.restriction(workspace_id, p) for p in names]

    def restricted_principals(self, workspace_id: str) -> set:
        return {dict(r)["principal"] for r in self._be.query_all(
            "SELECT principal FROM visibility_restrictions WHERE workspace_id=?",
            (workspace_id,))}

    def set_restriction(self, workspace_id: str, principal: str, group_ids, *,
                        set_by: str = "") -> dict:
        if not isinstance(principal, str) or not principal.strip():
            raise VisibilityError("principal is required")
        ids = self.checked_group_ids(workspace_id, group_ids)
        now = int(self._now())
        with self._be.transaction():
            self._be.upsert("visibility_restrictions",
                            ["workspace_id", "principal", "set_by", "created_at", "updated_at"],
                            ["workspace_id", "principal"], ["set_by", "updated_at"],
                            (workspace_id, principal, set_by or "", now, now))
            self._be.execute("DELETE FROM visibility_restriction_groups WHERE workspace_id=? "
                             "AND principal=?", (workspace_id, principal))
            for gid in ids:
                self._be.execute("INSERT INTO visibility_restriction_groups(workspace_id, "
                                 "principal, group_id) VALUES(?,?,?)",
                                 (workspace_id, principal, gid))
        return self.restriction(workspace_id, principal)

    def clear_restriction(self, workspace_id: str, principal: str, *,
                          only_set_by: Optional[str] = None) -> bool:
        """Lift a restriction. ``only_set_by`` lifts it only when that actor set it (single
        sign-on never lifts a restriction an administrator set by hand)."""
        cur = self.restriction(workspace_id, principal)
        if cur is None or (only_set_by is not None and cur.get("set_by") != only_set_by):
            return False
        with self._be.transaction():
            self._be.execute("DELETE FROM visibility_restriction_groups WHERE workspace_id=? "
                             "AND principal=?", (workspace_id, principal))
            self._be.execute("DELETE FROM visibility_restrictions WHERE workspace_id=? AND "
                             "principal=?", (workspace_id, principal))
        return True

    # ── single sign-on mappings ──────────────────────────────────────────────
    def mapping_groups(self, mapping_ids: Iterable[int]) -> Dict[int, List[str]]:
        ids = sorted({int(m) for m in mapping_ids})
        out: Dict[int, List[str]] = {m: [] for m in ids}
        if not ids:
            return out
        for r in self._be.query_all(
                "SELECT mapping_id, group_id FROM sso_mapping_visibility WHERE mapping_id IN "
                "(%s) ORDER BY group_id" % ", ".join("?" * len(ids)), ids):
            r = dict(r)
            out.setdefault(int(r["mapping_id"]), []).append(r["group_id"])
        return out

    def set_mapping_groups(self, mapping_id: int, workspace_id: str,
                           group_ids: Iterable[str]) -> None:
        self._be.execute("DELETE FROM sso_mapping_visibility WHERE mapping_id=?",
                         (int(mapping_id),))
        for gid in sorted(set(group_ids)):
            self._be.execute("INSERT INTO sso_mapping_visibility(mapping_id, workspace_id, "
                             "group_id) VALUES(?,?,?)", (int(mapping_id), workspace_id, gid))

    def clear_mapping_groups(self, mapping_ids: Iterable[int]) -> None:
        for m in {int(x) for x in mapping_ids}:
            self._be.execute("DELETE FROM sso_mapping_visibility WHERE mapping_id=?", (m,))

    # ── workspace teardown ───────────────────────────────────────────────────
    def purge_workspace(self, workspace_id: str) -> None:
        """Every group and restriction of a workspace, children first (call inside the
        workspace delete's transaction)."""
        for table in ("visibility_restriction_groups", "visibility_restrictions",
                      "sso_mapping_visibility", "visibility_groups"):
            self._be.execute(f"DELETE FROM {table} WHERE workspace_id=?", (workspace_id,))

    # ── resolution ───────────────────────────────────────────────────────────
    def resolve(self, workspace_id: Optional[str], principal: str, *,
                ancestors: Callable[[str], Sequence[str]] = _no_ancestors,
                scopes: Callable[[], Iterable[Tuple[str, str]]] = _no_scopes
                ) -> Optional[Visibility]:
        """The member's view of ``workspace_id``: None when unrestricted. Only groups OF
        THAT WORKSPACE count, whatever a row says. ``scopes`` yields the workspace's
        non-AWS scopes as ``(scope_uid, native_id)``, for the scrub."""
        if not workspace_id or not principal:
            return None
        r = self.restriction(workspace_id, principal)
        if r is None:
            return None
        ids = set(r["group_ids"])
        groups = tuple(compile_group(g) for g in self.list_groups(workspace_id)
                       if g["group_id"] in ids and g["workspace_id"] == workspace_id)
        return Visibility(workspace_id, principal, groups, ancestors=ancestors,
                          scopes=scopes)
