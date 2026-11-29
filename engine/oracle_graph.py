"""Oracle Cloud (OCI) access graph and attack paths (docs/MULTICLOUD_ROADMAP.md §6.3, path
#1: a security list open to the internet, an instance in a dynamic group, a policy that
lets the group administer the tenancy; path #2: a parent compartment's grant flowing
down; path #5: a weakly signed-in user who may change group membership).

THE GRAPH, from ``engine/oracle_inventory``'s reads::

    internet -EXPOSED_TO-> OracleVnic -ATTACHED_TO-> OracleInstance
    OracleInstance -HAS_ROLE-> OracleDynamicGroup -CAN_PRIVESC_TO-> AdminCapability
    OracleUser -HAS_ROLE-> OracleGroup -CAN_PRIVESC_TO-> AdminCapability

* **Exposure.** A VNIC with a ``public_ip`` whose subnet's security lists hold an ingress
  rule from 0.0.0.0/0 or ::/0, and a subnet route to an enabled internet gateway
  (``internet_route``): a 0.0.0.0/0 or ::/0 route makes the hop unconditioned, no route
  leaves the VNIC unexposed, and unread or narrower routes make it ``conditioned`` with
  why. A
  subnet that ``prohibit_internet_ingress`` is never exposed. A VNIC whose security lists
  admit nothing from the internet but which has network security groups is UNDETERMINED:
  their rules need ``use network-security-groups`` (D36, open), so it is reported as not
  evaluated, never as closed. Security lists and NSGs are unioned by OCI, so an open
  security list is exposure whatever the NSGs say.
* **Membership.** A dynamic group's ``matching_rule`` in the documented grammar: one
  condition ``variable =|!= 'value'``, or ``any|all {<condition>,...}``, over
  ``instance.id``, ``instance.compartment.id`` and ``tag.<namespace>.<key>.value`` (the
  instance's defined tags). Any other clause (``resource.*``, nesting, a form this module
  does not know) leaves the instance's membership UNDETERMINED.
* **Administration.** A statement of an ACTIVE root-compartment policy (only a policy
  attached to the root compartment can grant ``in tenancy``) that allows a subject to
  ``manage all-resources`` or ``manage policies`` in tenancy: the second lets the subject
  write itself the first. A ``where`` clause makes the hop conditioned. ``any-group`` and
  ``any-user`` cover every group, dynamic group and user. The grammar is Oracle's Policy
  Syntax page: ``Allow <subject> to <verb> <resource-type> in <location> where
  <conditions>``. Keywords are matched without regard to case: a stored statement was
  accepted by Oracle, so this can only find grants, never invent one. Endorse, Admit and
  Define (cross-tenancy) are not interpreted; a root statement this module cannot read
  leaves "no route" NOT ESTABLISHED rather than PASS.

* **A compartment's administration, inherited (path #2).** A statement that allows
  ``manage all-resources`` or ``manage policies`` in a compartment below the root, when
  that compartment has compartments under it. Oracle's "Policy Inheritance": "Compartments
  inherit any policies from their parent compartment", so the grant holds in every one of
  them. Each such compartment gets its own ``AdminCapability`` node. The location is
  resolved as "Policies and Compartment Hierarchies" writes it: a bare name is the
  compartment the policy is attached to or one directly under it, ``A:B:C`` is a path
  down from there, ``id <ocid>`` is the compartment itself. A location that cannot be
  resolved is reported, never dropped.
* **Changing a group's members (path #5).** Oracle's IAM policy reference gives
  AddUserToGroup the permissions GROUP_UPDATE and USER_UPDATE: ``use groups`` ("also need
  use users") and ``use users`` ("also need use groups"). A holder of both in tenancy can
  put a user, itself included, into any group, so the graph draws holder -CAN_PRIVESC_TO->
  each ``OracleGroup`` that administers the tenancy. The guard Oracle documents ("Let
  group admins manage group membership") is ``where target.group.name !=
  'Administrators'`` on both statements; ``guard_admits`` reads that form
  (``target.group.name`` or ``target.group.id``, ``=`` or ``!=``, alone or in
  ``any|all {...}``) and a group it excludes gets no edge. Any other ``where`` clause
  conditions the hop.

``OCI-PATH-01`` is decided by reachability over this graph, and so are ``OCI-PATH-02``
(an internet-reachable instance, or a user whose sign-in is weak, administers a
compartment and everything under it) and ``OCI-PATH-03`` (a user whose sign-in is weak
can add themself to a group that administers the tenancy). A weak sign-in is what
``OCI-IAM-01`` and ``OCI-IAM-02`` establish: a console password without MFA, or an active
API key past its age limit; ``engine/oracle_checks`` passes those facts in. The ranked
paths and choke points come from ``engine/cnapp_estate`` and ``engine/cnapp_correlate``
with the Oracle vocabulary, as Azure's and Google Cloud's do. Pure: no SDK, no I/O.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Set, Tuple

from engine import aws_checkdef as D
from engine import aws_deepplane, cnapp_estate
from engine import cnapp_correlate as C
from engine.aws_graph import SecurityGraph
from engine.oracle_inventory import READS, Snapshot

VOCAB = C.vocabulary(("oracle",))
INTERNET = "internet"
#: The whole internet, as a security rule's source.
_ANYWHERE = ("0.0.0.0/0", "::/0")
#: The grants that administer the tenancy: everything, or the power to write any policy.
ADMIN_RESOURCES = ("all-resources", "policies")
_PATH_COMPLIANCE = {"PCI-DSS": "7.2.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3",
                    "NIST": "AC-6"}

#: The reads OCI-PATH-01 rests on; a gap in any leaves it NOT EVALUATED.
PATH_INPUTS = ("regions", "instances", "vnic_attachments", "vnics", "subnets",
               "security_lists", "dynamic_groups", "policies")
#: What decides who is in a group and whether a user's sign-in is weak.
_USER_INPUTS = ("users", "api_keys", "groups", "group_memberships")
#: OCI-PATH-02 has both entries (an exposed instance, a weak sign-in) and the compartment
#: tree; OCI-PATH-03 has the users and the root compartment's policies.
SUBTREE_INPUTS = PATH_INPUTS + ("compartments",) + _USER_INPUTS
SELF_ADD_INPUTS = _USER_INPUTS + ("policies",)
#: check -> the reads it rests on.
INPUTS = {"OCI-PATH-01": PATH_INPUTS, "OCI-PATH-02": SUBTREE_INPUTS,
          "OCI-PATH-03": SELF_ADD_INPUTS}
#: AddUserToGroup needs a grant on both (GROUP_UPDATE and USER_UPDATE).
MEMBERSHIP_RESOURCES = ("groups", "users")


def admin_id(scope_uid: str) -> str:
    return f"ow:oracle:admin:{scope_uid}"


def compartment_admin_id(scope_uid: str, compartment: str) -> str:
    return f"{admin_id(scope_uid)}:{compartment}"


def _perm(read: str, why: str) -> D.Perm:
    return D.Perm(READS[read].permission, why, provider="oracle")


_USER_PERMS = (
    _perm("users", "list the users, with whether each can use a console password and has "
                   "MFA"),
    _perm("api_keys", "read when each user's API keys were created"),
    _perm("groups", "list the groups a policy statement names"),
    _perm("group_memberships", "read which users are in each group"))


DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    D.CheckDef(
        id="OCI-PATH-01", section="OCI-ATTACK-PATH", severity="CRITICAL",
        compliance=_PATH_COMPLIANCE,
        remediation="oci iam policy update --policy-id <POLICY_OCID> --statements "
                    "file://statements.json  # without the dynamic group's manage grant in "
                    "tenancy; or remove the instance's public IP or the 0.0.0.0/0 rule",
        risk="An instance that the internet can reach is in a dynamic group that a policy "
             "lets administer the whole tenancy (manage all-resources, or manage policies, "
             "which lets it grant itself anything). Code running on an instance can sign "
             "requests as the instance with no stored credential (instance principals). "
             "Anyone who breaks into the exposed service, through a weak password, a "
             "stolen key or an unpatched flaw, then holds tenancy administrator rights.",
        impact="Compromising one internet-facing instance gives control of the tenancy.",
        steps=("Narrow the policy statement: grant the dynamic group only what the "
               "instance's workload needs, in the compartment it needs it.",
               "Or narrow the dynamic group's matching rule so the exposed instance is not "
               "in it.",
               "Or remove the instance's public IP, or the security list rule that admits "
               "0.0.0.0/0, and reach it through the OCI Bastion service.",
               "Re-scan and confirm OCI-PATH-01 passes."),
        permissions=(_perm("instances", "list each compartment's instances; without it no instance "
                                        "is judged"),
                     _perm("vnic_attachments", "find which VNICs each instance is attached to"),
                     _perm("vnics", "read each VNIC's public IP, subnet and network "
                                    "security groups"),
                     _perm("subnets", "read each subnet's security lists"),
                     _perm("route_tables", "read each subnet's route to an internet gateway; "
                                           "without it the exposure is conditioned"),
                     _perm("internet_gateways", "read whether that internet gateway is "
                                                "enabled"),
                     _perm("security_lists", "read the ingress rules that decide exposure"),
                     _perm("dynamic_groups", "read each dynamic group's matching rule"),
                     _perm("policies", "read the policy statements that grant "
                                       "administration; without them no route is judged")),
        provider="oracle"),
    D.CheckDef(
        id="OCI-PATH-02", section="OCI-ATTACK-PATH", severity="HIGH",
        compliance=_PATH_COMPLIANCE,
        remediation="oci iam policy update --policy-id <POLICY_OCID> --statements "
                    "file://statements.json  # name the one compartment the group works "
                    "in, or grant less than manage all-resources on the parent",
        risk="A policy lets a group or dynamic group manage all-resources (or manage "
             "policies, which lets it grant itself the rest) in a compartment that has "
             "other compartments under it. Compartments inherit their parent's policies, "
             "so the grant reaches every compartment below, whatever the statement seems "
             "to name. Here the holder is easy to become: an instance the internet can "
             "reach, which signs requests as its dynamic group with no stored credential, "
             "or a user whose sign-in is weak (a console password with no MFA, or an old "
             "API key). Whoever takes that over administers the whole subtree.",
        impact="Compromising one exposed instance or one weak sign-in gives control of a "
               "compartment and every compartment under it.",
        steps=("Decide which compartment the group really works in, and name that one in "
               "the statement instead of its parent.",
               "Or grant the resource types the work needs instead of manage "
               "all-resources.",
               "Close the entry as well: turn on MFA or rotate the old API key for the "
               "user, or remove the instance's public IP or the 0.0.0.0/0 rule.",
               "Re-scan and confirm OCI-PATH-02 passes."),
        permissions=(_perm("compartments", "list the compartment tree; without it what a "
                                           "grant is inherited by is unknown"),
                     _perm("policies", "read the policy statements of the tenancy and each "
                                       "compartment"),
                     _perm("dynamic_groups", "read each dynamic group's matching rule"),
                     _perm("instances", "list the instances that may be in a dynamic "
                                        "group"),
                     _perm("vnics", "read each instance's public IP and subnet"),
                     _perm("security_lists", "read the ingress rules that decide "
                                             "exposure")) + _USER_PERMS,
        provider="oracle"),
    D.CheckDef(
        id="OCI-PATH-03", section="OCI-ATTACK-PATH", severity="HIGH",
        compliance=_PATH_COMPLIANCE,
        remediation="oci iam policy update --policy-id <POLICY_OCID> --statements "
                    "file://statements.json  # add: where target.group.name != "
                    "'Administrators' to both the use groups and the use users statement",
        risk="A user whose sign-in is weak (a console password with no MFA, or an old API "
             "key) is allowed to change group membership: they hold both use groups and "
             "use users in the tenancy, which is what adding a user to a group takes. "
             "Nothing in those statements excludes the group that administers the "
             "tenancy, so the user can add themself to it. Whoever gets the password or "
             "the key becomes a tenancy administrator in one request.",
        impact="A stolen password or API key of this user is enough to administer the "
               "tenancy.",
        steps=("Add the condition Oracle documents to both statements: where "
               "target.group.name != 'Administrators' (and any other group that "
               "administers the tenancy).",
               "Turn on MFA for the user, or rotate the old API key.",
               "Re-scan and confirm OCI-PATH-03 passes."),
        permissions=_USER_PERMS + (
            _perm("policies", "read the root compartment's policy statements; without "
                              "them no grant is judged"),),
        provider="oracle"),
)}
D.register(*DEFS.values())


# ── policy statements ───────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class Statement:
    """One ``Allow`` statement as Oracle's Policy Syntax page writes it."""
    subjects: Tuple[Tuple[str, str], ...]    # (kind, value); kind: group, group-id,
    #                                          dynamic-group, dynamic-group-id, any-group,
    #                                          any-user
    verb: str
    resource: str
    location: Tuple[str, str]                # ("tenancy", "") | ("compartment", x) |
    #                                          ("compartment-id", ocid)
    conditioned: bool
    text: str
    #: the where clause as written, "" when there is none
    condition: str = ""


_ALLOW = re.compile(
    r"^allow\s+(?P<subj>.+?)\s+to\s+(?P<verb>inspect|read|use|manage)\s+"
    r"(?P<res>[a-z0-9][a-z0-9-]*)\s+in\s+(?P<loc>tenancy|compartment\s+id\s+\S+|"
    r"compartment\s+\S+)(?:\s+where\s+(?P<cond>.+))?$", re.IGNORECASE | re.DOTALL)
_CROSS_TENANCY = re.compile(r"^(endorse|admit|define)\s", re.IGNORECASE)
_NAME = re.compile(r"^[A-Za-z0-9._-]+$")
_OCID = re.compile(r"^ocid1\.[a-z0-9.-]+\.[a-z0-9.-]*\.[a-z0-9]+$", re.IGNORECASE)


def _subjects(text: str) -> Optional[Tuple[Tuple[str, str], ...]]:
    """The comma-separated subjects; a later item without a keyword continues the kind
    before it ("group A-Admins, B-Admins"). None when any item is a form not on the
    Policy Syntax page (an identity-domain name, a quoted name)."""
    out: List[Tuple[str, str]] = []
    kind = None
    for part in (p.strip() for p in text.split(",")):
        words = part.split()
        low = [w.lower() for w in words]
        if low in (["any-group"], ["any-user"]):
            out.append((low[0], ""))
            kind = None
            continue
        if low[:2] in (["group", "id"], ["dynamic-group", "id"]) and len(words) == 3:
            kind, value = f"{low[0]}-id", words[2]
        elif low[:1] in (["group"], ["dynamic-group"]) and len(words) == 2:
            kind, value = low[0], words[1]
        elif low[:1] == ["id"] and len(words) == 2 and kind in ("group-id", "dynamic-group-id"):
            value = words[1]
        elif len(words) == 1 and kind in ("group", "dynamic-group"):
            value = words[0]
        else:
            return None
        if not (_OCID if kind.endswith("-id") else _NAME).match(value):
            return None
        out.append((kind, value))
    return tuple(out) or None


def parse_statement(text: str) -> Optional[Statement]:
    """An Allow statement, or None when ``text`` is not one this module can read."""
    t = " ".join(str(text or "").split())
    m = _ALLOW.match(t)
    if not m:
        return None
    subjects = _subjects(m.group("subj"))
    if subjects is None:
        return None
    loc = m.group("loc").split()
    location = (("tenancy", "") if loc[0].lower() == "tenancy"
                else ("compartment-id", loc[2]) if len(loc) == 3
                else ("compartment", loc[1]))
    return Statement(subjects, m.group("verb").lower(), m.group("res").lower(), location,
                     bool(m.group("cond")), t, (m.group("cond") or "").strip())


def is_cross_tenancy(text: str) -> bool:
    return bool(_CROSS_TENANCY.match(" ".join(str(text or "").split())))


def administers(s: Statement) -> bool:
    """Does the statement grant administration of wherever it names: everything, or the
    power to write its policies?"""
    return s.verb == "manage" and s.resource in ADMIN_RESOURCES


# ── dynamic group matching rules ────────────────────────────────────────────────────
_CONDITION = re.compile(r"^(?P<var>[A-Za-z0-9_.\-]+)\s*(?:(?P<op>!=|=)\s*'(?P<val>[^']*)')?$")
_GROUPED = re.compile(r"^(?P<q>any|all)\s*\{(?P<body>.*)\}$", re.IGNORECASE | re.DOTALL)


def _split_conditions(body: str) -> Optional[List[str]]:
    """Split on commas outside quotes; None on a nested group."""
    out, cur, quoted = [], [], False
    for ch in body:
        if ch == "'":
            quoted = not quoted
        if ch in "{}" and not quoted:
            return None
        if ch == "," and not quoted:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur).strip())
    return [c for c in out if c]


def _condition(cond: str, inst: Mapping) -> Optional[bool]:
    m = _CONDITION.match(cond.strip())
    if not m:
        return None
    var, op, val = m.group("var").lower(), m.group("op"), m.group("val")
    if var == "instance.id" and op:
        have = str(inst.get("id") or "")
    elif var == "instance.compartment.id" and op:
        have = str(inst.get("compartment_id") or "")
    elif var.startswith("tag.") and var.endswith(".value") and var.count(".") >= 3:
        ns, key = var[len("tag."):-len(".value")].split(".", 1)
        tags = inst.get("defined_tags") or {}
        if not isinstance(tags, Mapping):
            return None
        space = next((v for k, v in tags.items() if str(k).lower() == ns), None)
        if space is None:
            present, value = False, None
        else:
            hit = next((v for k, v in (space or {}).items() if str(k).lower() == key), None)
            present, value = hit is not None, hit
        if not op:
            return present
        if not present:
            return op == "!="
        # condition matching is case-insensitive (Oracle's Policy Syntax page)
        same = str(value).lower() == val.lower()
        return same if op == "=" else not same
    else:
        return None
    same = have.lower() == val.lower()
    return same if op == "=" else not same


def _decide(text: str, one) -> Optional[bool]:
    """One condition, or ``any|all {...}`` of them, each decided by ``one``. None when
    it cannot be decided."""
    g = _GROUPED.match(text)
    if g is None:
        return one(text)
    parts = _split_conditions(g.group("body"))
    if not parts:
        return None
    seen = [one(c) for c in parts]
    if g.group("q").lower() == "any":
        return True if True in seen else None if None in seen else False
    return False if False in seen else None if None in seen else True


def rule_matches(rule: str, inst: Mapping) -> Optional[bool]:
    """Does ``inst`` match a dynamic group's rule? None when it cannot be decided."""
    return _decide(" ".join(str(rule or "").split()), lambda c: _condition(c, inst))


# ── a where clause over the group a request targets ─────────────────────────────────
_TARGET_GROUP = re.compile(r"^target\.group\.(?P<var>name|id)\s*(?P<op>!=|=)\s*"
                           r"'(?P<val>[^']*)'$", re.IGNORECASE)


def guard_admits(condition: str, group: Mapping) -> Optional[bool]:
    """Does a statement's where clause admit a request that targets ``group``? True with
    no clause. The clause Oracle documents for protecting a group is ``target.group.name
    != 'Administrators'``; this reads ``target.group.name`` and ``target.group.id`` with
    ``=`` or ``!=`` and a quoted value, alone or in ``any|all {...}``, matched without
    regard to case as conditions are. None for anything else (a pattern, another
    variable): the caller conditions the hop."""
    text = " ".join(str(condition or "").split())
    if not text:
        return True

    def one(cond: str) -> Optional[bool]:
        m = _TARGET_GROUP.match(cond.strip())
        if not m:
            return None
        have = str(group.get("name" if m.group("var").lower() == "name" else "id") or "")
        same = have.lower() == m.group("val").lower()
        return same if m.group("op") == "=" else not same
    return _decide(text, one)


# ── the compartment tree ────────────────────────────────────────────────────────────
@dataclass
class Tree:
    """The tenancy's compartments: each one's name and what is directly under it. A
    DELETED compartment (the SDK's ``lifecycle_state``) keeps its name, so a statement
    that still names it resolves, and is ``gone``: nothing is in it or under it."""
    tenancy: str
    name: Dict[str, str] = field(default_factory=dict)
    children: Dict[str, List[str]] = field(default_factory=dict)
    gone: Set[str] = field(default_factory=set)

    def below(self, compartment: str) -> List[str]:
        """Every compartment under ``compartment`` that still exists, at any depth."""
        out, todo, seen = [], [compartment], set()
        while todo:
            c = todo.pop(0)
            if c in seen or c in self.gone:
                continue
            seen.add(c)
            out.append(c)
            todo += self.children.get(c, ())
        return out[1:]

    def child(self, parent: str, part: str) -> Optional[str]:
        """The compartment directly under ``parent`` that ``part`` (a name or an OCID)
        names, one that still exists before a deleted one; None when none or more than
        one does."""
        kids = self.children.get(parent, ())
        if _OCID.match(part):
            return part if part in kids else None
        for pool in ([c for c in kids if c not in self.gone],
                     [c for c in kids if c in self.gone]):
            hits = ([c for c in pool if self.name.get(c) == part]
                    or [c for c in pool if self.name.get(c, "").lower() == part.lower()])
            if hits:
                return hits[0] if len(hits) == 1 else None
        return None

    def label(self, compartment: str) -> str:
        return self.name.get(compartment) or compartment


def compartment_tree(snap: Snapshot) -> Tree:
    tree = Tree(snap.tenancy)
    for c in snap.rows.get("compartments", []):
        if not c.get("id"):
            continue
        cid = str(c["id"])
        if str(c.get("lifecycle_state") or "").upper() == "DELETED":
            tree.gone.add(cid)
        tree.name[cid] = str(c.get("name") or cid)
        tree.children.setdefault(str(c.get("compartment_id") or ""), []).append(cid)
    return tree


def resolve_location(st: Statement, attached: str, tree: Tree) -> Optional[str]:
    """The compartment a statement of a policy attached to ``attached`` grants in, as
    Oracle's "Policies and Compartment Hierarchies" writes a location; the tenancy's OCID
    for ``in tenancy``. None when it is not established: a name this scan cannot find, or
    one that both the attachment compartment and a compartment under it carry."""
    kind, value = st.location
    if kind == "tenancy":
        return tree.tenancy
    if kind == "compartment-id":
        return value if value == tree.tenancy or value in tree.name else None
    parts = value.split(":")
    if len(parts) == 1:
        own = attached != tree.tenancy and tree.name.get(attached, "").lower() == value.lower()
        kid = tree.child(attached, value)
        if own and kid:
            return None
        return attached if own else kid
    at: Optional[str] = attached
    for part in parts:
        at = tree.child(at, part) if at else None
    return at


# ── exposure ────────────────────────────────────────────────────────────────────────
def _rule_label(rule: Mapping) -> str:
    proto = str(rule.get("protocol") or "").strip().lower()
    if proto == "all":
        return "all traffic"
    name = {"6": "TCP", "17": "UDP", "1": "ICMP", "58": "ICMPv6"}.get(proto, f"protocol {proto}")
    opts = rule.get("tcp_options") if proto == "6" else rule.get("udp_options") if proto == "17" else None
    rng = (opts or {}).get("destination_port_range") if isinstance(opts, Mapping) else None
    if proto in ("6", "17") and not rng:
        return f"{name} all ports"
    if rng:
        lo, hi = rng.get("min"), rng.get("max")
        return f"{name} {lo}" if lo == hi else f"{name} {lo}-{hi}"
    return name


def _internet_rules(sl: Mapping) -> List[str]:
    out = []
    for r in sl.get("ingress_security_rules") or ():
        if not isinstance(r, Mapping):
            continue
        if str(r.get("source_type") or "CIDR_BLOCK").upper() != "CIDR_BLOCK":
            continue
        if str(r.get("source") or "").strip() in _ANYWHERE:
            out.append(_rule_label(r))
    return out


def _items(snap: Snapshot, read: str) -> List[dict]:
    return [x for row in snap.rows.get(read, []) for x in row.get("items") or ()
            if isinstance(x, Mapping)]


def _live(rec: Mapping) -> bool:
    return str(rec.get("lifecycle_state") or "").upper() not in (
        "TERMINATING", "TERMINATED", "DELETED", "DETACHED", "DETACHING")


# ── the graph ───────────────────────────────────────────────────────────────────────
@dataclass
class Build:
    graph: SecurityGraph
    admin: str
    #: instance id -> why its exposure is undetermined
    maybe: Dict[str, str] = field(default_factory=dict)
    #: (instance id, dynamic group id) -> the rule that could not be decided
    membership_unknown: Dict[Tuple[str, str], str] = field(default_factory=dict)
    #: root-compartment statements that could not be read as policy grammar
    unparsed: List[str] = field(default_factory=list)
    #: the same, of the policies attached below the root
    unparsed_below: List[str] = field(default_factory=list)
    #: manage statements whose compartment could not be resolved
    unresolved: List[str] = field(default_factory=list)
    #: root statements on groups or users whose compartment could not be resolved
    unresolved_membership: List[str] = field(default_factory=list)
    #: the compartments whose policies were not read
    policy_gaps: List[str] = field(default_factory=list)
    #: the groups whose members were not read
    member_gaps: List[str] = field(default_factory=list)
    #: a compartment's AdminCapability node -> the compartment
    subtrees: Dict[str, str] = field(default_factory=dict)
    #: (holder, group) where the holder may change the members of a group named
    #: Administrators that no read policy lets administer the tenancy
    unconfirmed: List[Tuple[str, str]] = field(default_factory=list)
    #: user id -> what is established about their sign-in
    weak: Mapping[str, "Weakness"] = field(default_factory=dict)
    tree: Tree = field(default_factory=lambda: Tree(""))


@dataclass(frozen=True)
class Weakness:
    """What OCI-IAM-01 and OCI-IAM-02 establish about one user's sign-in."""
    #: established, in those checks' words ("can sign in with a console password and MFA
    #: is not activated", "active key is 214 days old (limit 90)")
    reasons: Tuple[str, ...] = ()
    #: what the record or a read did not state
    unknown: Tuple[str, ...] = ()


_WHERE = "the policy statement has a where clause"


def _grant_edges(snap: Snapshot, b: Build, users: Mapping, groups: Mapping,
                 dgs: Mapping) -> None:
    """The CAN_PRIVESC_TO edges the policies' statements make: to the tenancy's
    administration, to a compartment's (when compartments inherit it), and to a group
    whose members the holder may change."""
    g, tree = b.graph, b.tree
    by_name = {("group", str(x.get("name") or "")): gid for gid, x in groups.items()}
    by_name.update({("dynamic-group", str(x.get("name") or "")): did for did, x in dgs.items()})
    lower = {(k, n.lower()): v for (k, n), v in by_name.items()}

    def holders_of(st: Statement) -> List[str]:
        holders: Set[str] = set()
        for kind, value in st.subjects:
            if kind in ("any-group", "any-user"):
                holders |= set(groups) | set(dgs)
                if kind == "any-user":
                    holders |= set(users)
            elif kind in ("group-id", "dynamic-group-id"):
                if value in (groups if kind == "group-id" else dgs):
                    holders.add(value)
            else:
                hit = by_name.get((kind, value)) or lower.get((kind, value.lower()))
                if hit:
                    holders.add(hit)
        return sorted(holders)

    # (holder, target) -> the edge's props; an unconditioned statement is never replaced
    # by a conditioned one that grants the same
    edges: Dict[Tuple[str, str], dict] = {}

    def grant(src: str, dst: str, conditioned: bool, **props) -> None:
        have = edges.get((src, dst))
        if have is None or (have["conditioned"] and not conditioned):
            edges[(src, dst)] = {"conditioned": conditioned, **props,
                                 **({"condition": _WHERE, "why_conditioned": [
                                     _WHERE + ", which the scan does not evaluate"]}
                                    if conditioned else {})}

    # holder -> "groups" | "users" -> the statements that let it update them in tenancy
    member: Dict[str, Dict[str, List[Tuple[Statement, str]]]] = {}
    for row in snap.rows.get("policies", []):
        attached = str(row.get("target"))
        if "gap" in row:
            b.policy_gaps.append(attached)
            continue
        root = attached == snap.tenancy
        for pol in row.get("items") or ():
            if not _live(pol):
                continue
            pname = str(pol.get("name") or pol.get("id") or "")
            for text in pol.get("statements") or ():
                st = parse_statement(text)
                if st is None:
                    if not is_cross_tenancy(text):
                        (b.unparsed if root else b.unparsed_below).append(str(text))
                    continue
                if st.location[0] == "tenancy" and not root:
                    continue             # only a root policy can grant "in tenancy"
                admin_grant = administers(st)
                updates = (() if admin_grant or st.verb not in ("use", "manage")
                           else MEMBERSHIP_RESOURCES if st.resource == "all-resources"
                           else (st.resource,) if st.resource in MEMBERSHIP_RESOURCES else ())
                if not admin_grant and not updates:
                    continue
                where = resolve_location(st, attached, tree)
                if where is None:
                    if admin_grant:
                        b.unresolved.append(st.text)
                    elif root:
                        b.unresolved_membership.append(st.text)
                    continue
                if where == snap.tenancy:
                    for h in holders_of(st):
                        if admin_grant:
                            grant(h, b.admin, st.conditioned,
                                  grant=f"{st.verb} {st.resource} in tenancy", policy=pname,
                                  statement=st.text)
                        for res in updates:
                            member.setdefault(h, {}).setdefault(res, []).append((st, pname))
                    continue
                if not admin_grant:
                    continue             # users and groups reside in the tenancy
                under = tree.below(where)
                if not under:
                    continue             # no compartment inherits it
                node = compartment_admin_id(snap.scope_uid, where)
                if node not in b.subtrees:
                    b.subtrees[node] = where
                    g.add_node(node, "AdminCapability", scope=snap.scope_uid,
                               name=f"administer compartment {tree.label(where)} and the "
                                    f"{len(under)} under it",
                               compartment=where, inherited_by=sorted(under))
                names = sorted(tree.label(c) for c in under)
                shown = ", ".join(names[:5]) + (f" and {len(names) - 5} more"
                                                if len(names) > 5 else "")
                for h in holders_of(st):
                    grant(h, node, st.conditioned,
                          grant=f"{st.verb} {st.resource} in compartment {tree.label(where)}, "
                                f"which the {len(under)} compartment(s) under it inherit "
                                f"({shown})",
                          policy=pname, statement=st.text)

    # who may change the members of a group that administers the tenancy
    administer = {src for (src, dst) in edges if dst == b.admin and src in groups}
    named = {gid for gid, x in groups.items()
             if str(x.get("name") or "").lower() == "administrators"}
    for h, by in sorted(member.items()):
        if h in dgs:
            continue                     # a dynamic group is no user it could add
        if not edges.get((h, b.admin), {"conditioned": True})["conditioned"]:
            continue                     # already administers the tenancy
        for target in sorted(administer | named):
            if target == h:
                continue
            best = None
            for sg, pg in by.get("groups", ()):
                ag = guard_admits(sg.condition, groups[target])
                for su, pu in by.get("users", ()):
                    au = guard_admits(su.condition, groups[target])
                    if ag is False or au is False:
                        continue
                    cand = (ag is None or au is None, sg, pg, su, pu)
                    if best is None or (best[0] and not cand[0]):
                        best = cand
            if best is None:
                continue
            if target not in administer:
                b.unconfirmed.append((h, target))
                continue
            conditioned, sg, pg, su, pu = best
            what = (f"{sg.verb} {sg.resource} in tenancy" if sg is su else
                    f"{sg.verb} {sg.resource} and {su.verb} {su.resource} in tenancy")
            grant(h, target, conditioned, grant=what, adds_member=True,
                  policy=", ".join(sorted({pg, pu})),
                  statement=sg.text if sg is su else f"{sg.text}; {su.text}")
    for (src, dst), props in sorted(edges.items()):
        g.add_edge(src, dst, "CAN_PRIVESC_TO", **props)


def build(snap: Snapshot, weak: Optional[Mapping[str, Weakness]] = None) -> Build:
    g = SecurityGraph()
    admin = admin_id(snap.scope_uid)
    b = Build(graph=g, admin=admin, weak=dict(weak or {}), tree=compartment_tree(snap))
    g.add_node(INTERNET, "InternetSource")
    g.add_node(admin, "AdminCapability", name="administer the tenancy",
               scope=snap.scope_uid)

    # identities
    users = {str(u["id"]): u for u in snap.rows.get("users", [])
             if u.get("id") and str(u.get("lifecycle_state") or "").upper() == "ACTIVE"}
    groups = {str(x["id"]): x for x in snap.rows.get("groups", [])
              if x.get("id") and _live(x)}
    dgs = {str(x["id"]): x for x in snap.rows.get("dynamic_groups", [])
           if x.get("id") and _live(x)}
    for uid, u in users.items():
        reasons = b.weak[uid].reasons if uid in b.weak else ()
        g.add_node(uid, "OracleUser", name=str(u.get("name") or uid),
                   **({"weak_sign_in": "; ".join(reasons)} if reasons else {}))
    for gid, x in groups.items():
        g.add_node(gid, "OracleGroup", name=str(x.get("name") or gid))
    for did, x in dgs.items():
        g.add_node(did, "OracleDynamicGroup", name=str(x.get("name") or did),
                   matching_rule=str(x.get("matching_rule") or ""))
    for row in snap.rows.get("group_memberships", []):
        if "gap" in row and str(row.get("target")) in groups:
            b.member_gaps.append(str(row["target"]))
        for m in row.get("items") or ():
            u, grp = str(m.get("user_id") or ""), str(m.get("group_id") or row["target"])
            if u in users and grp in groups and _live(m):
                g.add_edge(u, grp, "HAS_ROLE")

    # administration, of the tenancy and of compartments, and who may change a group
    _grant_edges(snap, b, users, groups, dgs)

    # compute, and the network in front of it
    subnets = {str(s["id"]): s for s in _items(snap, "subnets") if s.get("id")}
    route_tables = {str(r["id"]): r for r in _items(snap, "route_tables") if r.get("id")}
    gateways = {str(i["id"]): i for i in _items(snap, "internet_gateways") if i.get("id")}
    routes_read = all(n in snap.rows and n not in snap.gaps
                      for n in ("route_tables", "internet_gateways"))

    def internet_route(subnet: Mapping) -> Tuple[Optional[bool], str]:
        """Whether the subnet routes the internet to an enabled internet gateway: True for a
        0.0.0.0/0 or ::/0 rule to one; False when its route table was read and has none;
        None, with why, when that is not established."""
        if not routes_read:
            return None, ("the subnet's route table is not read, so a route to an internet "
                          "gateway is not established")
        rt = route_tables.get(str(subnet.get("route_table_id") or ""))
        if rt is None:
            return None, "the subnet's route table was not read"
        narrower = ""
        for rule in rt.get("route_rules") or ():
            target = str((rule or {}).get("network_entity_id") or "")
            if not target.startswith("ocid1.internetgateway."):
                continue
            gw = gateways.get(target)
            if gw is None:
                return None, f"internet gateway {target} was not read"
            if gw.get("is_enabled") is not True:
                continue
            dest = str((rule or {}).get("destination") or (rule or {}).get("cidr_block") or "")
            if dest in ("0.0.0.0/0", "::/0"):
                return True, ""
            narrower = narrower or dest
        if narrower:
            return None, (f"the subnet's route table sends only {narrower} to an internet "
                          f"gateway")
        return False, ""
    sls = {str(s["id"]): s for s in _items(snap, "security_lists") if s.get("id")}
    instances = {str(i["id"]): i for i in _items(snap, "instances")
                 if i.get("id") and _live(i)}
    for iid, inst in instances.items():
        g.add_node(iid, "OracleInstance", name=str(inst.get("display_name") or iid),
                   region=str(inst.get("region") or ""),
                   compartment=str(inst.get("compartment_id") or ""))
        for did, x in dgs.items():
            m = rule_matches(str(x.get("matching_rule") or ""), inst)
            if m is True:
                g.add_edge(iid, did, "HAS_ROLE")
            elif m is None:
                b.membership_unknown[(iid, did)] = str(x.get("matching_rule") or "")
    vnics = {}
    for row in snap.rows.get("vnics", []):
        v = row.get("item")
        if isinstance(v, Mapping) and v.get("id"):
            vnics[str(v["id"])] = v
    for a in _items(snap, "vnic_attachments"):
        if str(a.get("lifecycle_state") or "").upper() != "ATTACHED":
            continue
        iid, vid = str(a.get("instance_id") or ""), str(a.get("vnic_id") or "")
        v = vnics.get(vid)
        if iid not in instances or v is None:
            continue
        g.add_node(vid, "OracleVnic", name=str(v.get("display_name") or vid),
                   public_ip=v.get("public_ip"), private_ip=v.get("private_ip"))
        g.add_edge(vid, iid, "ATTACHED_TO")
        if not v.get("public_ip"):
            continue
        subnet = subnets.get(str(v.get("subnet_id") or ""))
        if subnet is None:
            b.maybe[iid] = "the VNIC's subnet was not read, so its security lists are unknown"
            continue
        if subnet.get("prohibit_internet_ingress") is True:
            continue
        open_rules, missing = [], []
        for sid in subnet.get("security_list_ids") or ():
            sl = sls.get(str(sid))
            if sl is None:
                missing.append(str(sid))
            else:
                open_rules += [f"{lbl} via {sl.get('display_name') or sid}"
                               for lbl in _internet_rules(sl)]
        if open_rules:
            routed, why = internet_route(subnet)
            if routed is False:
                continue                  # no route to an internet gateway: not reachable
            g.add_edge(INTERNET, vid, "EXPOSED_TO", conditioned=routed is not True,
                       ports=sorted(set(open_rules)), public_ip=str(v.get("public_ip")),
                       **({"condition": why} if routed is not True else {}))
        elif missing:
            b.maybe[iid] = (f"{len(missing)} of the subnet's security lists were not read, "
                            f"so whether they admit the internet is not established")
        elif v.get("nsg_ids"):
            b.maybe[iid] = ("no security list admits the internet, but the VNIC has network "
                            "security groups whose rules are not read (they need use "
                            "network-security-groups, decision D36)")
    return b


# ── the check and the ranked paths ──────────────────────────────────────────────────
def _in_edges(g: SecurityGraph, node: str, kinds) -> List[dict]:
    """The edges of ``kinds`` that end at ``node`` (SecurityGraph indexes only the
    outgoing side)."""
    return [e for k in kinds for e in g.edges(k) if e["dst"] == node]


def _uncond(e) -> bool:
    return not e["props"].get("conditioned")


def _exposure(g: SecurityGraph, iid: str) -> Optional[dict]:
    for e in _in_edges(g, iid, {"ATTACHED_TO"}):
        for x in _in_edges(g, e["src"], {"EXPOSED_TO"}):
            return x["props"]
    return None


def _routes(g: SecurityGraph, iid: str, admin: str) -> List[Tuple[str, dict]]:
    out = []
    for e in g.out_edges(iid, {"HAS_ROLE"}):
        for p in g.out_edges(e["dst"], {"CAN_PRIVESC_TO"}):
            if p["dst"] == admin:
                out.append((e["dst"], p["props"]))
    return out


def _name(g: SecurityGraph, nid: str) -> str:
    return str(((g.node(nid) or {}).get("props") or {}).get("name") or nid)


Row = Tuple[str, str, str]                     # (status, resource, message)


def _instance_rows(b: Build, terminal: str, can: str, skip=frozenset()) -> List[Row]:
    """One row per instance that reaches ``terminal`` through a dynamic group, or might:
    FAIL when the internet reaches it, NOT EVALUATED when its exposure or its membership
    is not established. ``can`` says what the terminal is."""
    g = b.graph
    rows: List[Row] = []
    holders = {e["src"] for e in _in_edges(g, terminal, {"CAN_PRIVESC_TO"})
               if (g.node(e["src"]) or {}).get("kind") == "OracleDynamicGroup"}
    for iid in sorted(n["id"] for n in g.nodes("OracleInstance")):
        if iid in skip:
            continue
        who = _name(g, iid)
        exposed = _exposure(g, iid)
        routes = _routes(g, iid, terminal)
        unknown = sorted(d for (i, d) in b.membership_unknown if i == iid and d in holders)
        if exposed and routes:
            for dg, grant in routes:
                # a route to an enabled internet gateway, when read, leaves no condition
                cond = [exposed["condition"]] if exposed.get("condition") else []
                if grant.get("conditioned"):
                    cond.append(_WHERE)
                rows.append(("FAIL", iid,
                             f"reachable from the internet ({', '.join(exposed['ports'])}, "
                             f"public IP {exposed['public_ip']}) and in dynamic group "
                             f"{_name(g, dg)}, which may {grant.get('grant')} (policy "
                             f"{grant.get('policy')}"
                             f"{'; a hop on the path carries a condition: ' + '; '.join(cond) if cond else ''}"
                             f") | {who}"))
        elif exposed and unknown:
            rows.append(("WARN", iid,
                         f"NOT EVALUATED — reachable from the internet, and whether it is in "
                         f"dynamic group {_name(g, unknown[0])}, which can {can}, is not "
                         f"established: its matching rule "
                         f"{b.membership_unknown[(iid, unknown[0])]!r} uses a clause this "
                         f"scan cannot decide | {who}"))
        elif iid in b.maybe and (routes or unknown):
            rows.append(("WARN", iid, f"NOT EVALUATED — it can {can} through "
                                      f"its dynamic group, and whether the internet reaches "
                                      f"it is not established: {b.maybe[iid]} | {who}"))
    return rows


def _unread(statements: List[str], which: str) -> str:
    return (f"NOT EVALUATED — {len(statements)} statement(s) of {which} are not in a form "
            f"this scan reads, so a grant they make is not established (first: "
            f"{statements[0][:160]!r})")


_ROOT_UNREAD = ("NOT EVALUATED — the root compartment's policies were not read, so the "
                "grants they make are not established")


def path_rows(snap: Snapshot, b: Build) -> List[Row]:
    """OCI-PATH-01: an internet-reachable instance whose dynamic group administers the
    tenancy."""
    rows = _instance_rows(b, b.admin, "administer the tenancy")
    if b.unparsed:
        rows.append(("WARN", snap.tenancy, _unread(b.unparsed, "the root compartment's "
                                                               "policies")))
    if snap.tenancy in b.policy_gaps:
        rows.append(("WARN", snap.tenancy, _ROOT_UNREAD))
    if not rows:
        if not b.graph.nodes("OracleInstance"):
            return [("INFO", snap.tenancy, "No compute instances in scope")]
        rows.append(("PASS", snap.tenancy, "No internet-reachable instance is in a dynamic "
                                           "group that can administer the tenancy"))
    return rows


def _tenancy_admins(b: Build) -> Set[str]:
    """Who a statement lets administer the tenancy with no condition."""
    return {e["src"] for e in _in_edges(b.graph, b.admin, {"CAN_PRIVESC_TO"}) if _uncond(e)}


def _user_holders(g: SecurityGraph, uid: str) -> List[str]:
    """What a statement may name to reach the user: the user, and each group they are in."""
    return [uid] + sorted(e["dst"] for e in g.out_edges(uid, {"HAS_ROLE"}))


def _held(g: SecurityGraph, uid: str, holder: str, props: Mapping) -> str:
    lead = "may" if holder == uid else f"in group {_name(g, holder)}, which may"
    return f"{lead} {props.get('grant')} (policy {props.get('policy')})"


def _weak_rows(b: Build, uid: str, found: List[str]) -> List[Row]:
    """``found`` is what the user holds. It FAILs when their sign-in is weak, is NOT
    EVALUATED when that is not established, and is no row when it is not weak."""
    w = b.weak.get(uid) or Weakness()
    who = _name(b.graph, uid)
    if w.reasons:
        return [("FAIL", uid, f"{'; '.join(w.reasons)}; {f} | {who}") for f in found]
    if w.unknown:
        return [("WARN", uid, f"NOT EVALUATED — whether the user's sign-in is weak is not "
                              f"established ({'; '.join(w.unknown)}); {f} | {who}")
                for f in found]
    return []


def _member_gap_rows(b: Build, wanted) -> List[Row]:
    """A group whose members were not read, when it holds what ``wanted`` picks."""
    g = b.graph
    return [("WARN", gid, f"NOT EVALUATED — the members of group {_name(g, gid)}, which "
                          f"may {e['props'].get('grant')}, were not read | {_name(g, gid)}")
            for gid in sorted(set(b.member_gaps))
            for e in g.out_edges(gid, {"CAN_PRIVESC_TO"}) if wanted(e)]


def subtree_rows(snap: Snapshot, b: Build) -> List[Row]:
    """OCI-PATH-02: an internet-reachable instance, or a user whose sign-in is weak,
    administers a compartment that has compartments under it. Whoever already administers
    the tenancy is not this finding."""
    g, tree = b.graph, b.tree
    admins = _tenancy_admins(b)
    rows: List[Row] = []
    skip = frozenset(n["id"] for n in g.nodes("OracleInstance")
                     if any(dg in admins for dg, _p in _routes(g, n["id"], b.admin)))
    for node in sorted(b.subtrees):
        rows += _instance_rows(b, node, _name(g, node), skip)
    for uid in sorted(n["id"] for n in g.nodes("OracleUser")):
        holders = _user_holders(g, uid)
        if admins & set(holders):
            continue
        found = []
        for h in holders:
            for e in g.out_edges(h, {"CAN_PRIVESC_TO"}):
                if e["dst"] in b.subtrees:
                    cond = (f"; a hop on the path carries a condition: {_WHERE}"
                            if e["props"].get("conditioned") else "")
                    found.append(_held(g, uid, h, e["props"])[:-1] + cond + ")")
        rows += _weak_rows(b, uid, found)
    unread = b.unparsed + b.unparsed_below
    if unread:
        rows.append(("WARN", snap.tenancy, _unread(unread, "the policies")))
    if b.unresolved:
        rows.append(("WARN", snap.tenancy,
                     f"NOT EVALUATED — {len(b.unresolved)} manage statement(s) name a "
                     f"compartment that is not among the compartments this scan listed, so "
                     f"what inherits the grant is not established (first: "
                     f"{b.unresolved[0][:160]!r})"))
    rows += [("WARN", c, f"NOT EVALUATED — the policies attached to compartment "
                         f"{tree.label(c) if c != snap.tenancy else 'root'} were not read, "
                         f"so the grants they make are not established")
             for c in sorted(b.policy_gaps)]
    rows += _member_gap_rows(b, lambda e: e["dst"] in b.subtrees)
    if not rows:
        if not any(tree.below(c) for c in tree.name):
            return [("INFO", snap.tenancy, "No compartment in scope has a compartment "
                                           "under it")]
        rows.append(("PASS", snap.tenancy,
                     "No internet-reachable instance and no user with a weak sign-in "
                     "administers a compartment that has compartments under it"))
    return rows


def self_add_rows(snap: Snapshot, b: Build) -> List[Row]:
    """OCI-PATH-03: a user whose sign-in is weak may change the members of a group that
    administers the tenancy, and so can add themself to it."""
    g = b.graph
    admins = _tenancy_admins(b)
    users = sorted(n["id"] for n in g.nodes("OracleUser"))
    rows: List[Row] = []
    for uid in users:
        holders = _user_holders(g, uid)
        if admins & set(holders):
            continue
        found = []
        for h in holders:
            for e in g.out_edges(h, {"CAN_PRIVESC_TO"}):
                target = e["dst"]
                if not e["props"].get("adds_member") or target in holders:
                    continue
                top = next((a["props"] for a in g.out_edges(target, {"CAN_PRIVESC_TO"})
                            if a["dst"] == b.admin), None)
                if top is None:
                    continue
                cond = sum(1 for p in (e["props"], top) if p.get("conditioned"))
                found.append(
                    f"{_held(g, uid, h, e['props'])} and so can add the user to group "
                    f"{_name(g, target)}, which may {top.get('grant')} (policy "
                    f"{top.get('policy')})"
                    + (f"; {cond} hop(s) on the path carry a condition: {_WHERE}"
                       if cond else ""))
        rows += _weak_rows(b, uid, found)
    if b.unparsed:
        rows.append(("WARN", snap.tenancy, _unread(b.unparsed, "the root compartment's "
                                                               "policies")))
    if b.unresolved_membership:
        rows.append(("WARN", snap.tenancy,
                     f"NOT EVALUATED — {len(b.unresolved_membership)} statement(s) on "
                     f"groups or users name a compartment that is not among the "
                     f"compartments this scan listed, so whether they hold in the tenancy "
                     f"is not established (first: {b.unresolved_membership[0][:160]!r})"))
    if snap.tenancy in b.policy_gaps:
        rows.append(("WARN", snap.tenancy, _ROOT_UNREAD))
    rows += [("WARN", h, f"NOT EVALUATED — it may change the members of group "
                         f"{_name(g, target)}, and no policy this scan read lets that group "
                         f"administer the tenancy, though Oracle documents a built-in "
                         f"policy for a group of that name: the route is not established "
                         f"| {_name(g, h)}")
             for h, target in sorted(set(b.unconfirmed))]
    rows += _member_gap_rows(b, lambda e: bool(e["props"].get("adds_member")))
    if not rows:
        if not users:
            return [("INFO", snap.tenancy, "No IAM users in scope")]
        rows.append(("PASS", snap.tenancy, "No user with a weak sign-in can add themself "
                                           "to a group that administers the tenancy"))
    return rows


def search_ends(g: SecurityGraph) -> Tuple[Set[str], Set[str]]:
    """(entries, terminals) of the path search, read from a stored graph alone: what
    ``analyze`` uses when every path check was decided. The what-if search
    (``engine/cnapp_whatif_scopes``) starts from these. The internet is an entry, and so
    is each user whose weak sign-in OCI-PATH-02 or OCI-PATH-03 fails on. A check the scan
    left NOT EVALUATED is not known from the graph, so its entries and terminals are
    included here and the stored paths can then be fewer than a rebuilt search finds."""
    priv = {"CAN_PRIVESC_TO"}
    caps = [n for n in g.nodes("AdminCapability")]
    subtrees = {n["id"] for n in caps if (n.get("props") or {}).get("compartment")}
    tenancy = {n["id"] for n in caps} - subtrees
    top = {e["src"] for a in tenancy for e in _in_edges(g, a, priv) if _uncond(e)}
    sources: Set[str] = {INTERNET}
    for n in g.nodes("OracleUser"):
        uid = n["id"]
        if not (n.get("props") or {}).get("weak_sign_in"):
            continue
        holders = set(_user_holders(g, uid))
        if top & holders:
            continue                     # already administers the tenancy: neither check's
        for h in holders:
            for e in g.out_edges(h, priv):
                dst = e["dst"]
                if dst in subtrees or (
                        e["props"].get("adds_member") and dst not in holders
                        and any(a["dst"] in tenancy for a in g.out_edges(dst, priv))):
                    sources.add(uid)
    admins = {a for a in tenancy | subtrees if _in_edges(g, a, priv)}
    return sources, admins


#: check -> its rows over a built graph.
ROWS = {"OCI-PATH-01": path_rows, "OCI-PATH-02": subtree_rows, "OCI-PATH-03": self_add_rows}


@dataclass
class Analysis:
    graph: SecurityGraph
    paths: List[C.AttackPath]
    chokes: List[C.ChokePoint]
    #: check id -> its rows; a check whose inputs have a gap has none (the caller reports
    #: it NOT EVALUATED)
    rows: Dict[str, List[Row]]
    caveats: List[str] = field(default_factory=list)


def analyze(snap: Snapshot, weak: Optional[Mapping[str, Weakness]] = None) -> Analysis:
    """The graph, each path check's rows, and the ranked paths. A check with an input
    missing has no rows here (the caller reports it NOT EVALUATED) and its paths are not
    ranked, with a caveat. ``weak`` is what is established about each user's sign-in."""
    b = build(snap, weak)
    g = b.graph
    missing = {cid: [r for r in reads if r in snap.gaps] for cid, reads in INPUTS.items()}
    rows = {cid: ROWS[cid](snap, b) for cid in INPUTS if not missing[cid]}
    caveats = [f"the {cid} attack paths are not ranked: the "
               f"{', '.join(READS[r].noun for r in gaps)} were not read"
               for cid, gaps in sorted(missing.items()) if gaps]
    # the entries and the terminals of the checks that were decided, and no others
    sources: Set[str] = set()
    admins: Set[str] = set()
    if "OCI-PATH-01" in rows:
        sources.add(INTERNET)
        admins.add(b.admin)
    if "OCI-PATH-02" in rows:
        sources.add(INTERNET)
        admins |= set(b.subtrees)
    if "OCI-PATH-03" in rows:
        admins.add(b.admin)
    kind_of = lambda n: (g.node(n) or {}).get("kind")               # noqa: E731
    # a user enters where a check found their sign-in weak
    sources |= {res for cid in ("OCI-PATH-02", "OCI-PATH-03") for st, res, _m in rows.get(cid, ())
                if st == "FAIL" and kind_of(res) == "OracleUser"}
    admins = {a for a in admins if _in_edges(g, a, {"CAN_PRIVESC_TO"})}
    searches = [cnapp_estate.enumerate_estate(
        g, sources, admins, set(), _uncond, aws_deepplane.is_exploitable,
        lambda n: False, vocab=VOCAB)] if admins and sources else []
    paths = cnapp_estate.total_order(p for s in searches for p in s.paths)[:C.TOP_N]
    chokes = C.choke_points(paths, kind_of, vocab=VOCAB)
    caveat = cnapp_estate.ranked_caveat(
        searches, len(paths), "the OCI-PATH rows are decided by reachability and are "
                              "not affected")
    return Analysis(g, paths, chokes, rows, caveats + ([caveat] if caveat else []))
