"""cnapp_pathproof — the evidence behind each hop of a ranked attack path.

A stored attack path is a list of hops, and a hop is an edge kind between two node ids. The
path says an attacker can walk it; it does not say what the scan read to believe each hop,
how firmly, or how a reviewer re-checks it. This module states that, per hop, from two
things only: the edge as the stored graph holds it (its kind, its ``basis`` token and its
properties), and a table of proof rules written from the scanner source that emits each
edge.

For every hop it answers:

  claim     what the hop asserts, in words
  strength  established | observed | conditioned | unverified | unknown, each derived from
            a property the edge carries, never from the kind alone
  facts     the edge's own properties, verbatim
  reads     the API operations the scanner's evidence for this edge comes from
  verify    read-only commands that re-read the same configuration, with the ids filled in
  limits    what this evidence does NOT establish

Rules it holds itself to:

  * Nothing is inferred. A hop whose edge the stored graph does not hold is ``unknown``; a
    kind or basis with no rule gets the edge's own facts and a sentence saying no rule is
    written, never a borrowed one.
  * A verify command is emitted only when every id it needs is in the graph. A command
    with a placeholder in it is not a verification.
  * Every operation named here is a describe/get/list read that exists in the provider's
    service model, and every hop edge the AWS scanner writes has a rule or a stated reason
    for having none (tests/test_cnapp_pathproof.py reads the scanner source and botocore).

Pure: no I/O, no SDK, no clock. The privilege-escalation rule catalogue is passed in by the
caller, which owns it.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

ESTABLISHED = "established"
OBSERVED = "observed"
CONDITIONED = "conditioned"
UNVERIFIED = "unverified"
UNKNOWN = "unknown"

#: Weakest first: a path is only as proven as its weakest hop.
STRENGTH_ORDER = (UNKNOWN, UNVERIFIED, CONDITIONED, ESTABLISHED, OBSERVED)

STRENGTH_MEANING = {
    ESTABLISHED: "Read from configuration, with no condition recorded on it.",
    OBSERVED: "Read from configuration, and traffic matching it was seen in flow logs.",
    CONDITIONED: "Holds only if an attacker can satisfy a policy or trust condition.",
    UNVERIFIED: "Derived from configuration the scanner itself marks as not confirmed.",
    UNKNOWN: "The stored graph holds no edge for this hop.",
}

_PROPS_NOT_FACTS = frozenset({"source", "target", "kind"})


def cli_flag(member: str) -> str:
    """An API input member as the AWS CLI spells its flag: NetworkInterfaceIds ->
    --network-interface-ids. Checked against botocore's own xform in the tests."""
    s = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", member)
    return "--" + re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", s).lower()


def cli_command(op: str) -> str:
    """'ec2.DescribeNetworkInterfaces' -> 'aws ec2 describe-network-interfaces'."""
    service, name = op.split(".", 1)
    return f"aws {CLI_SERVICE.get(service, service)} {cli_flag(name)[2:]}"


#: botocore service name -> the AWS CLI command that fronts it, where they differ.
CLI_SERVICE = {"s3": "s3api"}


# ── reading ids out of node ids ─────────────────────────────────────────────────
def _last(node_id: str) -> str:
    return node_id.rsplit("/", 1)[-1]


def _bucket(node_id: str) -> Optional[str]:
    return node_id.split(":::", 1)[1] if node_id.startswith("arn:aws") and ":::" in node_id else None


def _lb_arn(node_id: str) -> Optional[str]:
    arn = node_id[3:] if node_id.startswith("lb/") else node_id
    return arn if ":elasticloadbalancing:" in arn and ":loadbalancer/" in arn else None


def _is(node: Optional[dict], *kinds: str) -> bool:
    return bool(node) and node.get("kind") in kinds


class _Ctx:
    """One hop with its endpoints, as the rules see it."""

    def __init__(self, src: str, dst: str, kind: str, edge: dict, nodes: Dict[str, dict]):
        self.src, self.dst, self.kind, self.edge = src, dst, kind, edge
        self.src_node, self.dst_node = nodes.get(src), nodes.get(dst)

    def prop(self, name: str, default: Any = None) -> Any:
        return self.edge.get(name, default)


def _cmd(op: str, **members: Any) -> Optional[dict]:
    """A read-only command, or None when an id it needs is missing."""
    parts = [cli_command(op)]
    for member, value in members.items():
        if value is None or value == "" or value == []:
            return None
        if isinstance(value, (list, tuple)):
            value = " ".join(str(v) for v in value)
        parts.append(f"{cli_flag(member)} {value}")
    return {"operation": op, "members": sorted(members), "command": " ".join(parts)}


# ── the rules ───────────────────────────────────────────────────────────────────
# Each returns (claim, reads, verify commands, limits). Written from the function in
# engine/aws_live_scanner.py that emits the edge; the function is named beside each.

def _exposed_eni(c: _Ctx):
    # _check_exposure: classify_public_ip + route table + NACL + security groups, all four
    n = c.dst_node or {}
    ports = c.prop("ports") or "the recorded ports"
    claim = (f"{c.dst} has a public address and its route table, network ACL and security "
             f"groups all admit inbound {ports} over {c.prop('family') or 'IP'} from the internet.")
    vpc = n.get("vpc_id")
    flt = f"Name=vpc-id,Values={vpc}" if vpc else None
    verify = [
        _cmd("ec2.DescribeNetworkInterfaces", NetworkInterfaceIds=c.dst),
        _cmd("ec2.DescribeSecurityGroups", GroupIds=n.get("sg_ids")),
        _cmd("ec2.DescribeRouteTables", Filters=flt),
        _cmd("ec2.DescribeNetworkAcls", Filters=flt),
    ]
    return (claim,
            ["ec2.DescribeNetworkInterfaces", "ec2.DescribeRouteTables",
             "ec2.DescribeNetworkAcls", "ec2.DescribeSecurityGroups"],
            verify,
            ["Whether anything listens on these ports is not read.",
             "A host firewall on the workload is not read."])


def _attached_instance(c: _Ctx):
    # _check_exposure: eni.Attachment.InstanceId
    return (f"Network interface {c.src} is attached to instance {_last(c.dst)}.",
            ["ec2.DescribeNetworkInterfaces"],
            [_cmd("ec2.DescribeNetworkInterfaces", NetworkInterfaceIds=c.src)],
            [])


def _instance_profile(c: _Ctx):
    # _check_exposure: instance.IamInstanceProfile.Arn
    return (f"Instance {_last(c.src)} runs with instance profile {_last(c.dst)}.",
            ["ec2.DescribeInstances"],
            [_cmd("ec2.DescribeInstances", InstanceIds=_last(c.src))],
            ["Whether a process on the instance can reach the metadata service is not read."])


def _profile_role(c: _Ctx):
    # _check_exposure: profile_to_role, from the roles' InstanceProfileList in the IAM read
    return (f"Instance profile {_last(c.src)} carries role {_last(c.dst)}.",
            ["iam.GetAccountAuthorizationDetails"],
            [_cmd("iam.GetInstanceProfile", InstanceProfileName=_last(c.src))],
            [])


def _principal_policy_cmds(node_id: str, node: Optional[dict]) -> List[Optional[dict]]:
    name = _last(node_id)
    if _is(node, "IAMRole"):
        return [_cmd("iam.ListAttachedRolePolicies", RoleName=name),
                _cmd("iam.ListRolePolicies", RoleName=name)]
    if _is(node, "IAMUser"):
        return [_cmd("iam.ListAttachedUserPolicies", UserName=name),
                _cmd("iam.ListUserPolicies", UserName=name),
                _cmd("iam.ListGroupsForUser", UserName=name)]
    return []


def _privesc(c: _Ctx):
    # _build_identity_graph: evaluate_privesc_scoped over the principal's statements, its
    # permissions boundary and the account's SCP levels (_get_scp_context, which fails open)
    rules = c.prop("rules") or []
    claim = (f"{_last(c.src)} can reach administrator in this account: its effective "
             f"permissions satisfy {len(rules)} privilege-escalation rule{'' if len(rules) == 1 else 's'}"
             f"{' (' + ', '.join(rules) + ')' if rules else ''}.")
    return (claim,
            ["iam.GetAccountAuthorizationDetails", "organizations.DescribeOrganization",
             "organizations.ListParents", "organizations.ListPoliciesForTarget"],
            _principal_policy_cmds(c.src, c.src_node),
            ["The edge does not record whether the organization's service control policies "
             "could be read. A scan that cannot read them evaluates without that layer.",
             "Session policies applied when the role is assumed are not part of this read."])


def _assume(c: _Ctx):
    # _build_identity_graph: the role's trust policy statements
    who = "any principal" if c.prop("wildcard") else c.src
    return (f"The trust policy of role {_last(c.dst)} allows {who} to assume it.",
            ["iam.GetAccountAuthorizationDetails"],
            [_cmd("iam.GetRole", RoleName=_last(c.dst))],
            ["For a principal outside this account, its own permission to call "
             "sts:AssumeRole is not read."])


def _read_bucket(c: _Ctx):
    # _build_can_read_data: role_can_read_bucket over the role's statements, then the
    # resource control policy and the bucket's own policy for a deny
    b = _bucket(c.dst)
    return (f"The identity policies of {_last(c.src)} allow reading objects in bucket {b}.",
            ["iam.GetAccountAuthorizationDetails", "s3.GetBucketPolicy"],
            [*_principal_policy_cmds(c.src, c.src_node), _cmd("s3.GetBucketPolicy", Bucket=b)],
            ["An identity-policy grant is necessary for the read, not sufficient, which is "
             "why the scanner always marks this hop for verification."])


def _exposed_elbv2(c: _Ctx):
    # _l7_elbv2: an internet-facing load balancer and its listeners
    arn = _lb_arn(c.dst)
    return (f"Load balancer {_last(c.dst)} is internet-facing and listens on "
            f"{c.prop('ports') or 'the recorded ports'}.",
            ["elbv2.DescribeLoadBalancers", "elbv2.DescribeListeners", "elbv2.DescribeRules"],
            [_cmd("elbv2.DescribeLoadBalancers", LoadBalancerArns=arn),
             _cmd("elbv2.DescribeListeners", LoadBalancerArn=arn)],
            ["A web application firewall in front of the listener is not part of this hop."])


def _targets_elbv2(c: _Ctx):
    # _l7_resolve_target_groups: registered targets of the load balancer's target groups
    arn = _lb_arn(c.src)
    return (f"Load balancer {_last(c.src)} forwards to {_last(c.dst)} "
            f"({c.prop('target_type') or 'target'}).",
            ["elbv2.DescribeTargetGroups", "elbv2.DescribeTargetHealth"],
            [_cmd("elbv2.DescribeTargetGroups", LoadBalancerArn=arn)],
            ["Target health at this moment is not part of the stored edge."])


def _reads_only(claim: str, *reads: str):
    def rule(c: _Ctx):
        return (claim.format(src=c.src, dst=c.dst, to=_last(c.dst)), list(reads), [], [])
    return rule


#: (edge kind, basis token or None) -> (applies(ctx), rule). First match wins.
RULES: List[Tuple[Tuple[str, Optional[str]], Any, Any]] = [
    (("EXPOSED_TO", None), lambda c: _is(c.dst_node, "NetworkInterface"), _exposed_eni),
    (("ATTACHED_TO", None), lambda c: _is(c.dst_node, "EC2Instance"), _attached_instance),
    (("HAS_INSTANCE_PROFILE", None), lambda c: True, _instance_profile),
    (("HAS_ROLE", None), lambda c: _is(c.src_node, "InstanceProfile"), _profile_role),
    (("CAN_PRIVESC_TO", None), lambda c: bool(c.prop("rules")), _privesc),
    (("CAN_ASSUME", None), lambda c: _is(c.dst_node, "IAMRole"), _assume),
    (("CAN_READ_DATA", "identity-policy"), lambda c: _bucket(c.dst) is not None, _read_bucket),
    (("EXPOSED_TO", "l7-elbv2"), lambda c: True, _exposed_elbv2),
    (("TARGETS", "l7-elbv2"), lambda c: True, _targets_elbv2),
    (("EXPOSED_TO", "l7-classic-elb"), lambda c: True, _reads_only(
        "Classic load balancer {to} is internet-facing.", "elb.DescribeLoadBalancers")),
    (("TARGETS", "l7-classic-elb"), lambda c: True, _reads_only(
        "The classic load balancer forwards to {to}.", "elb.DescribeLoadBalancers")),
    (("EXPOSED_TO", "l7-cloudfront"), lambda c: True, _reads_only(
        "CloudFront distribution {to} is reachable from the internet.", "cloudfront.ListDistributions")),
    (("EXPOSED_TO", "l7-apigateway"), lambda c: True, _reads_only(
        "REST API {to} is reachable from the internet.", "apigateway.GetRestApis")),
    (("EXPOSED_TO", "l7-apigatewayv2"), lambda c: True, _reads_only(
        "HTTP or WebSocket API {to} is reachable from the internet.", "apigatewayv2.GetApis")),
    (("EXPOSED_TO", "l7-appsync"), lambda c: True, _reads_only(
        "GraphQL API {to} is reachable from the internet.", "appsync.ListGraphqlApis")),
    (("EXPOSED_TO", "l7-lambda-url"), lambda c: True, _reads_only(
        "Function {to} has a function URL reachable from the internet.",
        "lambda.ListFunctions", "lambda.GetFunctionUrlConfig")),
    (("EXPOSED_TO", "access-analyzer"), lambda c: True, _reads_only(
        "IAM Access Analyzer reports {to} as reachable by a principal outside the account.",
        "accessanalyzer.ListAnalyzers", "accessanalyzer.ListFindingsV2", "accessanalyzer.GetFindingV2")),
    (("EXPOSED_TO", "cloudtrail-bucket-policy"), lambda c: True, _reads_only(
        "The policy of trail bucket {to} admits a public principal.",
        "s3.GetBucketPolicy", "s3.GetPublicAccessBlock")),
    (("CAN_ASSUME", "cognito-unauth-identity-pool"), lambda c: True, _reads_only(
        "An identity pool hands unauthenticated callers credentials for role {to}.",
        "cognito-identity.ListIdentityPools", "cognito-identity.DescribeIdentityPool",
        "cognito-identity.GetIdentityPoolRoles")),
]

#: Hop edges the AWS scanner writes that have no rule yet, and why. A basis listed here
#: gets the edge's own facts and NO_RULE_TEXT. The test fails on a hop edge in the scanner
#: source that is in neither RULES nor here, so a new edge cannot go unproven unnoticed.
NO_RULE: Dict[Tuple[str, str], str] = {
    ("HAS_ROLE", "-"): "task and service-account roles come from stashed ECS and EKS reads not traced here",
    ("CAN_PRIVESC_TO", "eks-access-entry"): "EKS access entries are read in the cluster section; not traced here",
    ("CAN_PRIVESC_TO", "k8s-rbac"): "read from the cluster's API, not from AWS",
    ("CAN_ASSUME", "pl"): "IRSA and Pod Identity bindings carry a computed basis; not traced here",
    ("TARGETS", 'f"{basis}-lambda"'): "API integration targets carry a computed basis; not traced here",
    ("TARGETS", 'f"{basis}-http"'): "API integration targets carry a computed basis; not traced here",
    ("HAS_ROLE", "lambda-execution-role"): "read with the function configuration; not traced here",
    ("TARGETS", "l7-elbv2-ip"): "ip targets are joined to interfaces by address; not traced here",
    ("TARGETS", "l7-elbv2-ip-fargate"): "ip targets are joined to tasks by address; not traced here",
    ("TARGETS", "l7-elbv2-ip-kube"): "ip targets are joined to pods by address; not traced here",
    ("TARGETS", "l7-elbv2-alb"): "an ALB behind an NLB; not traced here",
    ("TARGETS", "l7-elbv2-lambda"): "lambda targets of a target group; not traced here",
    ("TARGETS", "l7-cloudfront-s3"): "origins are read from the distribution list; not traced here",
    ("TARGETS", "l7-cloudfront-origin"): "origins are read from the distribution list; not traced here",
    ("TARGETS", "l7-apigatewayv2-lambda"): "integrations are read per API; not traced here",
    ("EXPOSED_TO", "static-credential"): "derived by fusing identity findings, not from one read",
    ("HAS_ROLE", "ai-execution-role"): "read in the AI sections; not traced here",
}

NO_RULE_TEXT = ("No proof rule is written for this kind of hop yet, so only what the graph "
                "recorded about it is shown.")


def _strength(edge: Optional[dict]) -> Tuple[str, str]:
    """The hop's strength and the property that decides it."""
    if edge is None:
        return UNKNOWN, STRENGTH_MEANING[UNKNOWN]
    if edge.get("conditioned") or edge.get("has_condition"):
        which = "conditioned" if edge.get("conditioned") else "has_condition"
        return CONDITIONED, f"The edge is recorded with {which}=true. " + STRENGTH_MEANING[CONDITIONED]
    if edge.get("verified") is False:
        return UNVERIFIED, "The edge is recorded with verified=false. " + STRENGTH_MEANING[UNVERIFIED]
    conf = edge.get("confidence")
    if isinstance(conf, str) and "verify" in conf:
        return UNVERIFIED, f"The scanner labels this edge '{conf}'. " + STRENGTH_MEANING[UNVERIFIED]
    if edge.get("observed") is True:
        return OBSERVED, STRENGTH_MEANING[OBSERVED]
    return ESTABLISHED, STRENGTH_MEANING[ESTABLISHED]


def _facts(edge: Optional[dict]) -> List[dict]:
    if not edge:
        return []
    return [{"name": k, "value": edge[k]} for k in sorted(edge)
            if k not in _PROPS_NOT_FACTS and edge[k] is not None]


def _find_edge(edges_by_pair: Dict[Tuple[str, str], List[dict]], src: str, dst: str,
               kind: Optional[str]) -> Optional[dict]:
    cands = edges_by_pair.get((src, dst)) or []
    for e in cands:
        if e.get("kind") == kind:
            return e
    # the path names the kind it walked; another kind between the same pair is not its edge
    return None if kind else (cands[0] if cands else None)


def _rules_detail(ids: Iterable[str], catalogue: Sequence[dict]) -> List[dict]:
    by_id = {r.get("id"): r for r in catalogue or []}
    out = []
    for rid in ids or []:
        r = by_id.get(rid)
        out.append({"id": rid, "name": (r or {}).get("name"), "description": (r or {}).get("desc"),
                    # each inner list is alternatives; the principal needs one of every list
                    "requires": [list(alt) for alt in (r or {}).get("all_of", [])]})
    return out


def prove_hop(src: str, dst: str, kind: Optional[str], edge: Optional[dict],
              nodes: Dict[str, dict], privesc_rules: Sequence[dict] = ()) -> dict:
    strength, why = _strength(edge)
    out = {"from": src, "to": dst, "kind": kind or (edge or {}).get("kind") or "",
           "known": edge is not None, "strength": strength, "strength_reason": why,
           "basis": (edge or {}).get("basis"), "facts": _facts(edge),
           "claim": None, "reads": [], "verify": [], "verify_withheld": 0, "limits": [],
           "rule_written": False, "escalation_rules": []}
    if edge is None:
        out["claim"] = ("The path lists this hop, but the stored graph holds no such edge, so "
                        "there is nothing to state about how it was established.")
        return out
    c = _Ctx(src, dst, out["kind"], edge, nodes)
    for (k, basis), applies, rule in RULES:
        if k == c.kind and basis == edge.get("basis") and applies(c):
            claim, reads, verify, limits = rule(c)
            out.update(claim=claim, reads=list(reads), limits=list(limits), rule_written=True,
                       verify=[v for v in verify if v],
                       # a command needing an id the graph does not hold is left out, and counted
                       verify_withheld=sum(1 for v in verify if v is None))
            break
    else:
        out["claim"] = NO_RULE_TEXT
    if c.kind == "CAN_PRIVESC_TO" and edge.get("rules"):
        out["escalation_rules"] = _rules_detail(edge["rules"], privesc_rules)
    return out


def _terminal(node_id: str, node: Optional[dict], terminal_kind: str) -> dict:
    """What makes the end of the path worth reaching, as the graph records it."""
    kind = (node or {}).get("kind")
    if node is None:
        return {"node": node_id, "kind": None, "basis": None,
                "statement": "The stored graph does not hold the path's last node."}
    if kind in ("AdminCapability", "KubeAdminCapability"):
        return {"node": node_id, "kind": kind, "basis": "synthetic",
                "statement": "This is not a resource. It stands for holding administrator-"
                             "equivalent permissions, and a path reaches it through a "
                             "privilege-escalation hop."}
    if node.get("crown_jewel"):
        return {"node": node_id, "kind": kind, "basis": "crown_jewel",
                "statement": "The scan marked this resource as a crown jewel. The graph "
                             "records the mark, not a classification of what the resource holds."}
    return {"node": node_id, "kind": kind, "basis": None,
            "statement": f"The path ends here as a {terminal_kind or 'terminal'}; the graph "
                         "records no crown-jewel mark on the node."}


def prove_path(path: dict, graph: Optional[dict], privesc_rules: Sequence[dict] = ()) -> dict:
    """The proof of one stored path against one stored graph."""
    nodes = {n.get("id"): n for n in (graph or {}).get("nodes", [])}
    by_pair: Dict[Tuple[str, str], List[dict]] = {}
    for e in (graph or {}).get("edges", []):
        by_pair.setdefault((e.get("source"), e.get("target")), []).append(e)
    hops = []
    for h in path.get("edges", []):
        src, dst = h[0], h[1]
        kind = h[2] if len(h) > 2 else None
        hops.append(prove_hop(src, dst, kind, _find_edge(by_pair, src, dst, kind), nodes,
                              privesc_rules))
    counts = {s: sum(1 for h in hops if h["strength"] == s) for s in STRENGTH_ORDER}
    weakest = min(range(len(hops)), key=lambda i: STRENGTH_ORDER.index(hops[i]["strength"]),
                  default=None)
    firm = counts[ESTABLISHED] + counts[OBSERVED]
    nodes_path = path.get("nodes") or []
    return {
        "entry": path.get("entry"), "terminal": path.get("terminal"),
        "nodes": list(nodes_path), "hops": hops, "counts": counts,
        "hops_total": len(hops), "hops_firm": firm,
        "hops_with_rule": sum(1 for h in hops if h["rule_written"]),
        "weakest_hop": weakest,
        "weakest_strength": hops[weakest]["strength"] if weakest is not None else None,
        "terminal_basis": _terminal(path.get("terminal") or (nodes_path[-1] if nodes_path else ""),
                                    nodes.get(path.get("terminal")), path.get("terminal_kind") or ""),
        "graph_held": graph is not None,
    }


def prove_paths(paths: Sequence[dict], graph: Optional[dict],
                privesc_rules: Sequence[dict] = ()) -> List[dict]:
    return [prove_path(p, graph, privesc_rules) for p in paths or []]
