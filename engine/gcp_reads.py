"""The GCP API reads beyond Cloud Asset Inventory (docs/MULTICLOUD_ROADMAP.md §6.2), declared
once and enforced by the provider: the effective organization policy, a project's Access
Approval settings, and the Workspace directory's users, and a Dialogflow CX agent's parameters.

Cloud Asset Inventory holds what is SET. Three facts the checks need are not set anywhere
a listing shows: the effective organization policy a project lives under (Google computes
it from the hierarchy and the managed defaults; ``getEffectivePolicy`` is the only read
that states it), whether a project is enrolled in Access Approval (a settings object of
its own API), and whether a human account has 2-step verification (the Workspace
directory, not Cloud IAM). Each is one GET, declared here as an ``ApiRead``.

THE DECLARATION IS THE ALLOWLIST. ``providers/gcp_client.ApiReadSource`` sends a read only
when its name is in ``READS`` and every parameter matches the pattern declared for it, so
the set of GETs the scanner can send is exactly this table, reviewable in one place. The
host comes from ``engine/cnapp_endpoints`` (by role and service label, never a literal
here), the version is in the path, and every permission a refusal names is a read.

NEVER A FALSE CLEAN, the inventory's rules: a read that could not run is a gap, so its
checks are NOT EVALUATED; one target's failed read is that target's ``gap`` (a WARN on
it); a partial read says how many targets it missed. The Workspace read is opt-in per
connection (a customer id and an admin subject in the trust binding) and runs only then.

Pure: no SDK, no I/O. The plugin runs the collectors with the provider's source.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Protocol, Sequence, Tuple

from engine import gcp_checks_ai as AI
from engine import gcp_checks_governance as GOV
from engine.cnapp_endpoints import DIALOGFLOW_REGIONS
from engine import gcp_checks_org as ORG
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable
from engine.gcp_inventory import AssetRecord, Snapshot, normalize

#: More targets than this makes a read a gap: a scan never reports a partial answer as
#: whole.
MAX_TARGETS = 5000
_DIGITS = r"^[0-9]{1,20}$"


@dataclass(frozen=True)
class ApiRead:
    """One GET against a Google API, sent once per target.

    ``host_prefix`` is the first label of the host the environment registers for ``role``
    (``orgpolicy`` -> orgpolicy.googleapis.com); ``path`` carries the API version and the
    ``{params}``; ``params`` maps each to the pattern its value must match; ``query`` holds
    fixed query parameters, with ``{param}`` substituted. ``listing`` reads ``items_key``
    and follows ``nextPageToken``."""
    name: str
    host_prefix: str
    role: str                       # inventory | directory
    path: str
    params: Mapping[str, str]
    permission: str
    noun: str
    listing: bool = False
    items_key: str = ""
    query: Mapping[str, str] = field(default_factory=dict)
    #: the parameter that names a REGIONAL host: its value ``v`` sends the read to the
    #: registered host ``v-<host_prefix>``, and ``global`` to ``<host_prefix>`` itself
    regional: str = ""


#: Every constraint the organization-policy checks judge, under every name (twins
#: included): the only values the effective-policy read accepts.
CONSTRAINT_NAMES: Tuple[str, ...] = tuple(sorted({
    n for cid in ORG.CONSTRAINTS for n in ORG._names(ORG.CONSTRAINTS[cid][0])}))
_CONSTRAINT_PATTERN = "^(" + "|".join(re.escape(n) for n in CONSTRAINT_NAMES) + ")$"

#: A deny policy's attachment point, the full resource name the IAM v2 API takes
#: URL-encoded in the path (the read source quotes it, so its ``/`` are sent as ``%2F``).
#: Organizations and folders by number, and projects by number here.
_ATTACHMENT = (r"^cloudresourcemanager\.googleapis\.com/(projects|folders|organizations)/"
               r"[0-9]{1,20}$")

#: A Dialogflow CX agent's project (a number or an id) and an agent's or flow's id.
_GCP_PROJECT = r"^([0-9]{1,20}|[a-z][a-z0-9-]{4,28}[a-z0-9])$"
_CX_ID = r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$"
_CX = "/v3/projects/{project}/locations/{location}/agents/{agent}"
#: global, or a region Google's Dialogflow region page lists
CX_LOCATIONS = ("global",) + DIALOGFLOW_REGIONS
_EMAIL = r"^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}$"
_CX_PARAMS = {"project": _GCP_PROJECT,
              "location": "^(" + "|".join(re.escape(x) for x in CX_LOCATIONS) + ")$",
              "agent": _CX_ID}

READS: Dict[str, ApiRead] = {r.name: r for r in (
    ApiRead("effective_org_policy", "orgpolicy", "inventory",
            "/v2/projects/{project}/policies/{constraint}:getEffectivePolicy",
            {"project": _DIGITS, "constraint": _CONSTRAINT_PATTERN},
            "orgpolicy.policy.get", "effective organization policy"),
    ApiRead("access_approval_settings", "accessapproval", "inventory",
            "/v1/projects/{project}/accessApprovalSettings",
            {"project": _DIGITS}, "accessapproval.settings.get", "Access Approval settings"),
    # IAM deny policies (iam v2 policies.listPolicies, then policies.get: the listing
    # carries only metadata, "policy rules are omitted"). Read for every project of the
    # scope and every folder and organization above it, since a deny applies down the
    # hierarchy. The Deny Reviewer role carries both permissions; it can be granted on an
    # organization only, so a connection rooted lower leaves these reads refused (a gap).
    ApiRead("deny_policies", "iam", "inventory", "/v2/policies/{attachment}/denypolicies",
            {"attachment": _ATTACHMENT}, "iam.denypolicies.list", "IAM deny policies",
            listing=True, items_key="policies"),
    ApiRead("deny_policy", "iam", "inventory", "/v2/policies/{attachment}/denypolicies/{policy}",
            {"attachment": _ATTACHMENT, "policy": r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"},
            "iam.denypolicies.get", "IAM deny policy"),
    # A Dialogflow CX agent's intents, entity types, flows and each flow's pages: the
    # redact flag of every intent and form parameter and of every developer entity type
    # (GCP-AI-25). Google serves a global agent from dialogflow.googleapis.com and every
    # other region from [region-id]-dialogflow.googleapis.com (``regional``).
    # INTENT_VIEW_PARTIAL leaves the training phrases out, so they are never read.
    ApiRead("dialogflow_intents", "dialogflow", "inventory", _CX + "/intents", _CX_PARAMS,
            "dialogflow.intents.list", "Dialogflow CX intents", listing=True,
            items_key="intents", query={"intentView": "INTENT_VIEW_PARTIAL"},
            regional="location"),
    ApiRead("dialogflow_entity_types", "dialogflow", "inventory", _CX + "/entityTypes",
            _CX_PARAMS, "dialogflow.entityTypes.list", "Dialogflow CX entity types",
            listing=True, items_key="entityTypes", regional="location"),
    ApiRead("dialogflow_flows", "dialogflow", "inventory", _CX + "/flows", _CX_PARAMS,
            "dialogflow.flows.list", "Dialogflow CX flows", listing=True, items_key="flows",
            regional="location"),
    ApiRead("dialogflow_pages", "dialogflow", "inventory", _CX + "/flows/{flow}/pages",
            {**_CX_PARAMS, "flow": _CX_ID}, "dialogflow.pages.list", "Dialogflow CX pages",
            listing=True, items_key="pages", regional="location"),
    # Whether a Workspace user is a member, direct or nested, of a group a VPC Service
    # Controls ingress rule names (Directory API members.hasMember; it "Checks whether the
    # given user is a member of the group"). Its own credential and scope
    # (admin.directory.group.member.readonly), so the users read never depends on it.
    ApiRead("workspace_group_member", "admin", "directory",
            "/admin/directory/v1/groups/{group}/hasMember/{member}",
            {"group": _EMAIL, "member": _EMAIL}, "admin.directory.members.hasMember",
            "Workspace group membership"),
    ApiRead("workspace_users", "admin", "directory", "/admin/directory/v1/users",
            {"customer": r"^(my_customer|C[0-9a-z]{6,})$"},
            "admin.directory.users.list", "Workspace users", listing=True, items_key="users",
            query={"customer": "{customer}", "maxResults": "500", "projection": "basic"}),
)}


class ReadSource(Protocol):
    """What the collectors need: one declared read, by name, with its parameters. Raises
    ``ReadDenied`` (``action`` = the permission), ``ReadThrottled`` or ``ReadUnavailable``;
    never returns a partial listing as if whole."""

    def get(self, name: str, **params: str): ...


def target_key(name: str, params: Mapping[str, str]) -> str:
    """The row key of one target: the parameters in declaration order, joined by ``/``."""
    read = READS[name]
    return "/".join(str(params[p]) for p in read.params)


def validate_params(read: ApiRead, params: Mapping[str, str]) -> Optional[str]:
    """Why ``params`` are not what ``read`` declares, or None. A value must match its
    pattern WHOLE: ``re.match`` with a trailing ``$`` also accepts the value followed by a
    newline (``"123\\n"``), so the declaration would not be the exact allowlist it claims
    to be (R-76)."""
    for p, pattern in read.params.items():
        if p not in params:
            return f"{read.name}: missing parameter {p!r}"
        if not re.fullmatch(pattern, str(params[p])):
            return f"{read.name}: parameter {p}={str(params[p])[:60]!r} is not an accepted value"
    extra = sorted(set(params) - set(read.params))
    if extra:
        return f"{read.name}: unexpected parameter(s) {extra}"
    return None


# ── the effective organization policy ────────────────────────────────────────────────
def effective_policy_targets(snap: Snapshot, inv: Mapping[str, List[AssetRecord]]
                             ) -> List[Tuple[str, str]]:
    """(project number, constraint) for every organization-policy check whose set-policy
    walk decides nothing for a project: exactly the rows that would be WARN "not
    established", which is what the read is for."""
    out: List[Tuple[str, str]] = []
    for project in snap.projects:
        per = {"org_policies": [r for r in inv.get("org_policies", []) if r.project == project],
               "_hierarchy": [r for r in inv.get("org_policies", []) if not r.project]}
        for cid, (constraint, _kind, _what) in ORG.CONSTRAINTS.items():
            if ORG.verdict_from_set_policies(project, per, snap, cid) is None:
                out.append((project, constraint))
    return out


#: A v2 effective policy -> the check's verdict, judged by the organization-policy module's
#: own rules (it owns the vocabulary; this module owns the read).
effective_verdict = ORG.effective_verdict


def _run(source: ReadSource, snap: Snapshot, name: str, targets: Sequence[Mapping[str, str]],
         *, max_targets: int = MAX_TARGETS) -> None:
    """Run one declared read over its targets and record the rows on ``snap.reads[name]``:
    ``{"target": key, "item": ...}`` (or ``"items"`` for a listing) or ``{"target": key,
    "gap": why}``; the read's gap or partial statement on the snapshot."""
    read = READS[name]
    if len(targets) > max_targets:
        snap.reads[name] = []
        snap.gaps[name] = (f"{len(targets)} targets exceed the limit of {max_targets}; none was "
                           f"read, rather than some")
        return
    rows: List[dict] = []
    failed = 0
    for params in targets:
        problem = validate_params(read, params)
        key = "/".join(str(v) for v in params.values()) if problem else target_key(name, params)
        row: Dict[str, object] = {"target": key}
        if problem:
            row["gap"] = problem
            failed += 1
            rows.append(row)
            continue
        try:
            got = source.get(name, **params)
            row["items" if read.listing else "item"] = got
        except ReadDenied as e:
            row["gap"] = f"the read was refused ({e})"
            snap.denied[name] = getattr(e, "action", "") or read.permission
            failed += 1
        except ReadThrottled as e:
            row["gap"] = f"the read was throttled after retries ({e})"
            failed += 1
        except ReadUnavailable as e:
            row["gap"] = f"the read could not be completed ({e})"
            failed += 1
        snap.calls += 1
        rows.append(row)
    snap.reads[name] = rows
    if targets and failed == len(targets):
        snap.gaps[name] = f"the {read.noun} of none of the {len(targets)} target(s) could be read"
    elif failed:
        snap.partial[name] = f"the {read.noun} of {failed} of {len(targets)} target(s) could not be read"


def collect_effective_policies(source: ReadSource, snap: Snapshot,
                               inv: Optional[Mapping[str, List[AssetRecord]]] = None) -> None:
    inv = normalize(snap) if inv is None else inv
    targets = [{"project": p, "constraint": c} for p, c in effective_policy_targets(snap, inv)]
    _run(source, snap, "effective_org_policy", targets)


def collect_access_approval(source: ReadSource, snap: Snapshot) -> None:
    _run(source, snap, "access_approval_settings", [{"project": p} for p in snap.projects])


def deny_attachments(snap: Snapshot) -> List[str]:
    """Every project of the scope and every folder and organization above one, as the
    attachment points deny policies are read at."""
    out = set()
    for p in snap.projects:
        out.add(f"cloudresourcemanager.googleapis.com/projects/{p}")
        for a in snap.ancestors.get(p, []):
            out.add(f"cloudresourcemanager.googleapis.com/{a}")
    return sorted(out)


def collect_deny_policies(source: ReadSource, snap: Snapshot) -> None:
    """List the deny policies at every attachment point, then read each one's rules."""
    _run(source, snap, "deny_policies", [{"attachment": a} for a in deny_attachments(snap)])
    targets = []
    for row in snap.reads.get("deny_policies", []):
        for pol in row.get("items") or ():
            pid = str((pol or {}).get("name") or "").rsplit("/", 1)[-1]
            if pid:
                targets.append({"attachment": row["target"], "policy": pid})
    _run(source, snap, "deny_policy", targets)


# ── a Dialogflow CX agent's parameters ───────────────────────────────────────────────
def dialogflow_targets(inv: Mapping[str, List[AssetRecord]]) -> List[Dict[str, str]]:
    """The agents that log conversations, in global or a listed region: the only ones
    GCP-AI-25 says more about."""
    out = []
    for rec in inv.get("dialogflow_agents", []):
        got = AI.cx_agent(rec)
        if got and got[1] in CX_LOCATIONS and AI.cx_logging_on(rec):
            out.append({"project": got[0], "location": got[1], "agent": got[2]})
    return out


def _slim_parameter(p: Mapping, name_key: str) -> dict:
    return {name_key: str(p.get(name_key) or ""), "entityType": str(p.get("entityType") or ""),
            "redact": p.get("redact") is True}


def _slim(name: str, item: Mapping) -> dict:
    """Only what GCP-AI-25 reads: names and redact flags. A page's fulfillment texts and
    an entity type's entries are not kept."""
    base = {"name": str(item.get("name") or ""), "displayName": str(item.get("displayName") or "")}
    if name == "dialogflow_intents":
        base["parameters"] = [_slim_parameter(p, "id") for p in item.get("parameters") or ()
                              if isinstance(p, Mapping)]
    elif name == "dialogflow_entity_types":
        base["redact"] = item.get("redact") is True
    elif name == "dialogflow_pages":
        form = item.get("form") if isinstance(item.get("form"), Mapping) else {}
        base["form"] = {"parameters": [_slim_parameter(p, "displayName")
                                       for p in form.get("parameters") or ()
                                       if isinstance(p, Mapping)]}
    return base


def collect_dialogflow(source: ReadSource, snap: Snapshot,
                       inv: Optional[Mapping[str, List[AssetRecord]]] = None) -> None:
    """Each logging agent's intents, entity types and flows, then each flow's pages."""
    inv = normalize(snap) if inv is None else inv
    targets = dialogflow_targets(inv)
    for name in ("dialogflow_intents", "dialogflow_entity_types", "dialogflow_flows"):
        _run(source, snap, name, targets)
    pages = []
    for row in snap.reads.get("dialogflow_flows", []):
        project, location, agent = (str(row["target"]).split("/", 2) + ["", ""])[:3]
        for flow in row.get("items") or ():
            fid = str((flow or {}).get("name") or "").rsplit("/", 1)[-1]
            if fid:
                pages.append({"project": project, "location": location, "agent": agent,
                              "flow": fid})
    _run(source, snap, "dialogflow_pages", pages)
    for name in ("dialogflow_intents", "dialogflow_entity_types", "dialogflow_flows",
                 "dialogflow_pages"):
        for row in snap.reads.get(name, []):
            if "items" in row:
                row["items"] = [_slim(name, i) for i in row["items"] or () if isinstance(i, Mapping)]


# ── the groups an ingress rule names ─────────────────────────────────────────────────
def group_member_targets(inv: Mapping[str, List[AssetRecord]]) -> List[Dict[str, str]]:
    """(group, user) for every group an enforced ingress rule names and every user an IAM
    binding in the snapshot holds: the only pairs an ingress decision can ask about."""
    groups = sorted({str(i)[len("group:"):]
                     for pols in GOV.perimeter_ingress(inv.get("service_perimeters", [])).values()
                     for pol in pols
                     for i in ((pol.get("ingressFrom") or {}).get("identities") or ())
                     if str(i).startswith("group:")})
    if not groups:
        return []
    users = sorted({str(m)[len("user:"):]
                    for recs in inv.values() for r in recs
                    for b in ((getattr(r, "iam", None) or {}).get("bindings") or ())
                    for m in (b.get("members") or ()) if str(m).startswith("user:")})
    return [{"group": g, "member": u} for g in groups for u in users]


def collect_group_members(source: ReadSource, snap: Snapshot,
                          inv: Optional[Mapping[str, List[AssetRecord]]] = None) -> None:
    inv = normalize(snap) if inv is None else inv
    _run(source, snap, "workspace_group_member", group_member_targets(inv))


def collect_workspace_users(source: ReadSource, snap: Snapshot, customer: str) -> None:
    _run(source, snap, "workspace_users", [{"customer": customer}])


def collect_all(source: Optional[ReadSource], snap: Snapshot, *,
                workspace: Optional[ReadSource] = None, customer: str = "",
                groups: Optional[ReadSource] = None) -> None:
    """Every declared read the session can make. No ``source`` leaves the reads unrun (their
    checks then say so); the Workspace read runs only with a ``workspace`` source and a
    customer id (the connection's opt-in), and the group membership read only with a
    ``groups`` source under the same opt-in."""
    if source is not None:
        inv = normalize(snap)
        collect_effective_policies(source, snap, inv)
        collect_access_approval(source, snap)
        collect_deny_policies(source, snap)
        collect_dialogflow(source, snap, inv)
    if workspace is not None and customer:
        collect_workspace_users(workspace, snap, customer)
    if groups is not None and customer:
        collect_group_members(groups, snap)


# ── what the checks read back ────────────────────────────────────────────────────────
def row_for(snap: Snapshot, name: str, key: str) -> Optional[dict]:
    """The recorded row of one target, or None when the read did not run at all."""
    rows = snap.reads.get(name)
    if rows is None:
        return None
    return next((r for r in rows if r.get("target") == key), None)


def effective_policy(snap: Snapshot, project: str, constraint: str) -> Optional[dict]:
    """The recorded effective-policy row for (project, constraint); None when not read."""
    return row_for(snap, "effective_org_policy", f"{project}/{constraint}")
