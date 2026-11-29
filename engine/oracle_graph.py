"""Oracle Cloud (OCI) access graph and attack paths (docs/MULTICLOUD_ROADMAP.md §6.3, path
#1: a security list open to the internet, an instance in a dynamic group, a policy that
lets the group administer the tenancy).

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

``OCI-PATH-01`` is decided by reachability over this graph. The ranked paths and choke
points come from ``engine/cnapp_estate`` and ``engine/cnapp_correlate`` with the Oracle
vocabulary, as Azure's and Google Cloud's do. Pure: no SDK, no I/O.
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


def admin_id(scope_uid: str) -> str:
    return f"ow:oracle:admin:{scope_uid}"


def _perm(read: str, why: str) -> D.Perm:
    return D.Perm(READS[read].permission, why, provider="oracle")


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
                     bool(m.group("cond")), t)


def is_cross_tenancy(text: str) -> bool:
    return bool(_CROSS_TENANCY.match(" ".join(str(text or "").split())))


def is_admin_grant(s: Statement) -> bool:
    return s.verb == "manage" and s.resource in ADMIN_RESOURCES and s.location[0] == "tenancy"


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


def rule_matches(rule: str, inst: Mapping) -> Optional[bool]:
    """Does ``inst`` match a dynamic group's rule? None when it cannot be decided."""
    text = " ".join(str(rule or "").split())
    g = _GROUPED.match(text)
    if g is None:
        return _condition(text, inst)
    parts = _split_conditions(g.group("body"))
    if not parts:
        return None
    seen = [_condition(c, inst) for c in parts]
    if g.group("q").lower() == "any":
        return True if True in seen else None if None in seen else False
    return False if False in seen else None if None in seen else True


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


def build(snap: Snapshot) -> Build:
    g = SecurityGraph()
    admin = admin_id(snap.scope_uid)
    b = Build(graph=g, admin=admin)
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
        g.add_node(uid, "OracleUser", name=str(u.get("name") or uid))
    for gid, x in groups.items():
        g.add_node(gid, "OracleGroup", name=str(x.get("name") or gid))
    for did, x in dgs.items():
        g.add_node(did, "OracleDynamicGroup", name=str(x.get("name") or did),
                   matching_rule=str(x.get("matching_rule") or ""))
    for row in snap.rows.get("group_memberships", []):
        for m in row.get("items") or ():
            u, grp = str(m.get("user_id") or ""), str(m.get("group_id") or row["target"])
            if u in users and grp in groups and _live(m):
                g.add_edge(u, grp, "HAS_ROLE")

    # administration, from the root compartment's active policies
    by_name = {("group", str(x.get("name") or "")): gid for gid, x in groups.items()}
    by_name.update({("dynamic-group", str(x.get("name") or "")): did for did, x in dgs.items()})
    lower = {(k, n.lower()): v for (k, n), v in by_name.items()}
    for row in snap.rows.get("policies", []):
        if str(row.get("target")) != snap.tenancy:
            continue                     # only a root policy can grant "in tenancy"
        for pol in row.get("items") or ():
            if not _live(pol):
                continue
            for text in pol.get("statements") or ():
                st = parse_statement(text)
                if st is None:
                    if not is_cross_tenancy(text):
                        b.unparsed.append(str(text))
                    continue
                if not is_admin_grant(st):
                    continue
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
                for h in sorted(holders):
                    g.add_edge(h, admin, "CAN_PRIVESC_TO", conditioned=st.conditioned,
                               grant=f"{st.verb} {st.resource} in tenancy",
                               policy=str(pol.get("name") or pol.get("id") or ""),
                               statement=st.text,
                               **({"why_conditioned": [
                                   "the policy statement has a where clause, which the scan "
                                   "does not evaluate"]} if st.conditioned else {}))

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
@dataclass
class Analysis:
    graph: SecurityGraph
    paths: List[C.AttackPath]
    chokes: List[C.ChokePoint]
    rows: List[Tuple[str, str, str]]           # (status, resource, message) for OCI-PATH-01
    caveats: List[str] = field(default_factory=list)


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


def path_rows(snap: Snapshot, b: Build) -> List[Tuple[str, str, str]]:
    g, admin = b.graph, b.admin
    instances = [n["id"] for n in g.nodes("OracleInstance")]
    rows: List[Tuple[str, str, str]] = []
    admin_dgs = {e["src"] for e in _in_edges(g, admin, {"CAN_PRIVESC_TO"})
                 if (g.node(e["src"]) or {}).get("kind") == "OracleDynamicGroup"}
    for iid in sorted(instances):
        who = _name(g, iid)
        exposed = _exposure(g, iid)
        routes = _routes(g, iid, admin)
        unknown = sorted(d for (i, d) in b.membership_unknown if i == iid and d in admin_dgs)
        if exposed and routes:
            for dg, grant in routes:
                # a route to an enabled internet gateway, when read, leaves no condition
                cond = [exposed["condition"]] if exposed.get("condition") else []
                if grant.get("conditioned"):
                    cond.append("the policy statement has a where clause")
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
                         f"dynamic group {_name(g, unknown[0])}, which can administer the "
                         f"tenancy, is not established: its matching rule "
                         f"{b.membership_unknown[(iid, unknown[0])]!r} uses a clause this "
                         f"scan cannot decide | {who}"))
        elif iid in b.maybe and (routes or unknown):
            rows.append(("WARN", iid, f"NOT EVALUATED — it can administer the tenancy through "
                                      f"its dynamic group, and whether the internet reaches "
                                      f"it is not established: {b.maybe[iid]} | {who}"))
    if b.unparsed:
        rows.append(("WARN", snap.tenancy,
                     f"NOT EVALUATED — {len(b.unparsed)} statement(s) of the root "
                     f"compartment's policies are not in a form this scan reads, so a grant "
                     f"they make is not established (first: {b.unparsed[0][:160]!r})"))
    if not rows:
        if not instances:
            return [("INFO", snap.tenancy, "No compute instances in scope")]
        rows.append(("PASS", snap.tenancy, "No internet-reachable instance is in a dynamic "
                                           "group that can administer the tenancy"))
    return rows


def analyze(snap: Snapshot) -> Analysis:
    """The graph, OCI-PATH-01's rows, and the ranked paths. With a path input missing the
    rows are left to the caller (NOT EVALUATED) and nothing is ranked, with a caveat."""
    b = build(snap)
    g = b.graph
    gaps = [r for r in PATH_INPUTS if r in snap.gaps]
    if gaps:
        why = ", ".join(READS[r].noun for r in gaps)
        return Analysis(g, [], [], [], caveats=[
            f"the attack paths are not ranked: the {why} were not read"])
    admins = {b.admin} if _in_edges(g, b.admin, {"CAN_PRIVESC_TO"}) else set()
    kind_of = lambda n: (g.node(n) or {}).get("kind")               # noqa: E731
    searches = [cnapp_estate.enumerate_estate(
        g, {INTERNET}, admins, set(), _uncond, aws_deepplane.is_exploitable,
        lambda n: False, vocab=VOCAB)] if admins else []
    paths = cnapp_estate.total_order(p for s in searches for p in s.paths)[:C.TOP_N]
    chokes = C.choke_points(paths, kind_of, vocab=VOCAB)
    caveat = cnapp_estate.ranked_caveat(
        searches, len(paths), "the OCI-PATH-01 rows are decided by reachability and are "
                              "not affected")
    return Analysis(g, paths, chokes, path_rows(snap, b), [caveat] if caveat else [])
