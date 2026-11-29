"""cnapp_pathproof — the evidence behind each hop of a ranked attack path.

A stored attack path is a list of hops, and a hop is an edge kind between two node ids. The
path says an attacker can walk it; it does not say what the scan read to believe each hop,
how firmly, or how a reviewer re-checks it. This module states that, per hop, from two
things only: the edge as the stored graph holds it (its kind, its ``basis`` token and its
properties), and a table of proof rules written from the scanner source that emits each
edge.

For every hop it answers:

  claim     what the hop asserts, in words
  strength  established | observed | conditioned | unverified | assumed | unknown, each derived from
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
ASSUMED = "assumed"
UNKNOWN = "unknown"

#: Weakest first: a path is only as proven as its weakest hop.
STRENGTH_ORDER = (UNKNOWN, ASSUMED, UNVERIFIED, CONDITIONED, ESTABLISHED, OBSERVED)

STRENGTH_MEANING = {
    ESTABLISHED: "Read from configuration, with no condition recorded on it.",
    OBSERVED: "Read from configuration, and traffic matching it was seen in flow logs.",
    CONDITIONED: "Holds only if an attacker can satisfy a policy or trust condition.",
    UNVERIFIED: "Derived from configuration the scanner itself marks as not confirmed.",
    ASSUMED: "Modelled, not read: the scan read a condition that makes this step "
             "possible, and did not observe the step itself.",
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


#: services whose API is global: a command to them names no region
_GLOBAL_SERVICES = frozenset({"iam", "organizations", "cloudfront", "route53"})


def _region_of(values) -> Optional[str]:
    """The region an ARN among ``values`` names (arn:partition:service:REGION:...)."""
    for v in values:
        for s in (v if isinstance(v, (list, tuple)) else [v]):
            parts = str(s).split(":")
            if len(parts) > 4 and parts[0] == "arn" and parts[3]:
                return parts[3]
    return None


def _cmd(op: str, **members: Any) -> Optional[dict]:
    """A read-only command, or None when an id it needs is missing.

    A regional command names its region when an ARN it carries states one: without it the
    command ran against the reviewer's default region and answered NotFound for a resource
    in another (review 2026-11-22 follow-up, PP-5). When no ARN states it, the command is
    left without a region (never a placeholder) and the hop says where to run it."""
    parts = [cli_command(op)]
    for member, value in members.items():
        if value is None or value == "" or value == []:
            return None
        if isinstance(value, (list, tuple)):
            value = " ".join(str(v) for v in value)
        parts.append(f"{cli_flag(member)} {value}")
    regional = op.split(".", 1)[0] not in _GLOBAL_SERVICES
    region = _region_of(members.values()) if regional else None
    if region:
        parts.append(f"--region {region}")
    return {"operation": op, "members": sorted(members), "command": " ".join(parts),
            "region_unstated": regional and not region}


# ── the rules ───────────────────────────────────────────────────────────────────
# Each returns (claim, reads, verify commands, limits). Written from the function in
# engine/aws_live_scanner.py that emits the edge; the function is named beside each.

def _exposed_eni(c: _Ctx):
    # _check_exposure: classify_public_ip + route table + NACL + security groups, all four
    n = c.dst_node or {}
    by_family = c.prop("ports_by_family")
    if isinstance(by_family, dict) and by_family:
        # a dual-stack interface: each family's own ports (review 2026-11-22, PP-7)
        what = "; ".join(f"{ports} over {fam}" for fam, ports in sorted(by_family.items()))
    else:
        what = f"{c.prop('ports') or 'the recorded ports'} over {c.prop('family') or 'IP'}"
    claim = (f"{c.dst} has a public address and its route table, network ACL and security "
             f"groups all admit inbound {what} from the internet.")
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


SCP_NOT_RECORDED = ("The edge does not record whether the organization's service control "
                    "policies could be read. A scan that cannot read them evaluates without "
                    "that layer.")

#: ``scp_layer`` values that mean the layer was wanted and could not be read.
SCP_GAPS = frozenset({"organizations_unreadable", "parents_unreadable", "policies_unreadable"})


def _depends_on(edge: dict, scp_statuses: Dict[str, str]) -> List[dict]:
    """The layers this hop's verdict was reached under, as the edge records them. ``gap``
    is true when a layer that could have removed the hop was not read."""
    status = edge.get("scp_layer")
    if not status:
        return []
    return [{"layer": "Service control policies", "status": status,
             "gap": status in SCP_GAPS,
             # the scanner's own sentence for the outcome; an outcome it has no sentence
             # for keeps its token and is not explained
             "statement": (scp_statuses or {}).get(status)}]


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
            ([] if c.prop("scp_layer") else [SCP_NOT_RECORDED])
            + ["Session policies applied when the role is assumed are not part of this read."])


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


def _read_store(c: _Ctx):
    # _dspm_emit (RDS, DynamoDB, Redshift, OpenSearch, EFS, Kinesis ...) and the secrets
    # pass (Secrets Manager, SSM Parameter Store): aws_deepplane.role_can_read_store over the
    # role's statements, for the read actions of the store's kind. A secret's own resource
    # policy is read too; the other kinds have none the scanner reads (review 2026-11-22
    # follow-up, PP-4: these hops had no rule).
    n = c.dst_node or {}
    what = f"{n.get('kind') or 'data store'} {n.get('name') or _last(c.dst)}"
    secret = ":secretsmanager:" in c.dst
    reads = ["iam.GetAccountAuthorizationDetails"] + (
        ["secretsmanager.GetResourcePolicy"] if secret else [])
    verify = [*_principal_policy_cmds(c.src, c.src_node)] + (
        [_cmd("secretsmanager.GetResourcePolicy", SecretId=c.dst)] if secret else [])
    limits = ["The grant is matched on the read actions of the store's kind. The store's "
              "own access controls (database users, a key policy, network rules) are not "
              "part of this hop, which is why the scanner marks it for verification."]
    return (f"The identity policies of {_last(c.src)} allow reading {what}.",
            reads, verify, limits)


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


def _attached_task(c: _Ctx):
    # _stash_fargate_task: the task's attachment details name its network interface
    return (f"Network interface {c.src} belongs to Fargate task {_last(c.dst)}.",
            ["ecs.ListTasks", "ecs.DescribeTasks", "ec2.DescribeNetworkInterfaces"],
            [_task_cmd(c.dst), _cmd("ec2.DescribeNetworkInterfaces", NetworkInterfaceIds=c.src)],
            [])


def _task_cmd(task_arn: str) -> Optional[dict]:
    """describe-tasks needs the cluster, which only the long task ARN form carries."""
    tail = task_arn.split(":task/", 1)[1].split("/") if ":task/" in task_arn else []
    return _cmd("ecs.DescribeTasks", cluster=tail[0] if len(tail) == 2 else None, tasks=task_arn)


def _task_role(c: _Ctx):
    # _stash_fargate_task: overrides.taskRoleArn, else the task definition's taskRoleArn
    return (f"Fargate task {_last(c.src)} runs its containers as role {_last(c.dst)}.",
            ["ecs.ListTasks", "ecs.DescribeTasks", "ecs.DescribeTaskDefinition"],
            [_task_cmd(c.src)],
            ["Whether code in the container can be made to use the role is not read."])


def _lambda_role(c: _Ctx):
    # _l7_lambda_roles: the Role on this region's list_functions answer
    return (f"Function {c.src.rsplit(':', 1)[-1]} executes as role {_last(c.dst)}.",
            ["lambda.ListFunctions"],
            [_cmd("lambda.GetFunctionConfiguration", FunctionName=c.src if c.src.startswith("arn:") else None)],
            [])


def _targets_elbv2_kind(what: str, extra_read: Optional[str], limit: str):
    # _l7_resolve_target_groups: every target type shares the two target-group reads
    def rule(c: _Ctx):
        arn = _lb_arn(c.src)
        reads = ["elbv2.DescribeTargetGroups", "elbv2.DescribeTargetHealth"]
        return (f"Load balancer {_last(c.src)} forwards to {what} {_last(c.dst)}.",
                reads + ([extra_read] if extra_read else []),
                [_cmd("elbv2.DescribeTargetGroups", LoadBalancerArn=arn)],
                [limit, "Target health at this moment is not part of the stored edge."])
    return rule


_BY_ADDRESS = ("The target is registered by IP address and matched to this workload by "
               "private address inside the target group's VPC.")


def _cf_id(node_id: str) -> Optional[str]:
    return node_id[3:] if node_id.startswith("cf/") else None


def _cloudfront_s3(c: _Ctx):
    # _l7_cloudfront: an origin with an S3OriginConfig, the bucket named from its domain
    return (f"CloudFront distribution {_cf_id(c.src) or c.src} serves from bucket {_bucket(c.dst) or c.dst}.",
            ["cloudfront.ListDistributions"],
            [_cmd("cloudfront.GetDistribution", Id=_cf_id(c.src))],
            ["The bucket is named from the origin's domain name.",
             "Whether the bucket can be read other than through the distribution is not part of this hop."])


def _cloudfront_origin(c: _Ctx):
    # _l7_cloudfront: a custom origin whose domain is a load balancer's DNS name
    return (f"CloudFront distribution {_cf_id(c.src) or c.src} forwards to load balancer {_last(c.dst)}.",
            ["cloudfront.ListDistributions", "elbv2.DescribeLoadBalancers"],
            [_cmd("cloudfront.GetDistribution", Id=_cf_id(c.src))],
            ["The origin is matched to the load balancer by DNS name."])


def _api_id(node_id: str, prefix: str) -> Optional[str]:
    return node_id[len(prefix):] if node_id.startswith(prefix) else None


def _api_backend(version: int, what: str):
    # _l7_backend_edges: each route or method to the backend its integration invokes; the
    # edge is conditioned unless some route reaching the backend needs no credential
    def rule(c: _Ctx):
        if version == 1:
            aid = _api_id(c.src, "apigw/")
            reads = ["apigateway.GetRestApis", "apigateway.GetResources"]
            verify = [_cmd("apigateway.GetResources", restApiId=aid, embed="methods" if aid else None)]
        else:
            aid = _api_id(c.src, "apigwv2/")
            reads = ["apigatewayv2.GetApis", "apigatewayv2.GetIntegrations", "apigatewayv2.GetRoutes"]
            verify = [_cmd("apigatewayv2.GetIntegrations", ApiId=aid),
                      _cmd("apigatewayv2.GetRoutes", ApiId=aid)]
        target = c.dst.rsplit(":", 1)[-1] if what == "function" else _last(c.dst)
        limits = []
        if c.prop("auth") is None:
            limits.append("The edge carries no auth posture: it was drawn from the "
                          "integrations alone, which happens when the routes could not be read.")
        if what == "load balancer":
            limits.append("The integration's host is matched to the load balancer by DNS name.")
        return (f"API {aid or c.src} invokes {what} {target}"
                f"{' (weakest route auth: ' + str(c.prop('auth')) + ')' if c.prop('auth') is not None else ''}.",
                reads, verify, limits)
    return rule


def _cluster_of(node: Optional[dict]) -> Optional[str]:
    arn = (node or {}).get("cluster_arn")
    return _last(arn) if arn else None


def _eks_access_entry(c: _Ctx):
    # _kiem_access_finding: an access entry whose policies or groups give cluster admin
    cluster = _cluster_of(c.dst_node)
    # Drawn conditioned when the policy is scoped to namespaces: that is not cluster-wide
    # administration, and the claim says so (review 2026-11-22 follow-up, PP-6).
    return (f"{_last(c.src)} holds an EKS access entry on cluster {cluster or 'of this path'} "
            + ("whose admin policy may be scoped to some namespaces, so cluster-wide "
               "administration is not established." if c.prop("conditioned")
               else "that gives it cluster-admin."),
            ["eks.ListAccessEntries", "eks.DescribeAccessEntry", "eks.ListAssociatedAccessPolicies"],
            [_cmd("eks.DescribeAccessEntry", clusterName=cluster, principalArn=c.src),
             _cmd("eks.ListAssociatedAccessPolicies", clusterName=cluster, principalArn=c.src)],
            ["The aws-auth ConfigMap, the older way to grant the same access, is not this hop."])


_CLUSTER_API = "This is read through the cluster's own API. No AWS call re-reads it."


def _k8s_rbac(c: _Ctx):
    # _check_kspm: a ClusterRoleBinding that grants cluster-admin to a ServiceAccount
    n = c.src_node or {}
    return (f"A ClusterRoleBinding grants cluster-admin to ServiceAccount "
            f"{n.get('namespace') or '?'}/{n.get('name') or _last(c.src)}.",
            [], [], [_CLUSTER_API])


def _pod_sa(c: _Ctx):
    # _stash_kube_workload_graph: the pod's serviceAccountName
    n = c.dst_node or {}
    return (f"Pod {(c.src_node or {}).get('name') or c.src} runs as ServiceAccount "
            f"{n.get('namespace') or '?'}/{n.get('name') or c.dst}.",
            [], [], [_CLUSTER_API])


def _irsa(c: _Ctx):
    # _stash_kube_workload_graph: the ServiceAccount's role annotation, admitted by the
    # role's trust policy for the cluster's OIDC provider (aws_kube.irsa_trust_verdict)
    n = c.src_node or {}
    # The scanner draws this edge conditioned when the trust was NOT confirmed (no OIDC
    # issuer, or a trust policy it could not read). Only the annotation is then a fact
    # (review 2026-11-22 follow-up, PP-3).
    trust = (" The role's trust policy was not confirmed for this cluster (no OIDC issuer, "
             "or the policy could not be read), so only the annotation is established."
             if c.prop("conditioned") else
             ", and the role's trust policy was checked against the cluster's OIDC provider.")
    return (f"ServiceAccount {n.get('namespace') or '?'}/{n.get('name') or c.src} is annotated "
            f"with role {_last(c.dst)}" + (trust if trust.startswith(",") else "." + trust),
            ["iam.GetAccountAuthorizationDetails"],
            [_cmd("iam.GetRole", RoleName=_last(c.dst))],
            ["The annotation itself is read through the cluster's own API.",
             "A trust policy that could not be read leaves this hop conditional rather than removing it."])


def _irsa_trust(c: _Ctx):
    # _stash_kube_workload_graph: a trust that admits a ServiceAccount nobody annotated
    n = c.src_node or {}
    return (f"The trust policy of role {_last(c.dst)} admits ServiceAccount "
            f"{n.get('namespace') or '?'}/{n.get('name') or c.src}, which carries no annotation for it.",
            ["iam.GetAccountAuthorizationDetails"],
            [_cmd("iam.GetRole", RoleName=_last(c.dst))],
            ["Using it needs a pod that projects a token for that ServiceAccount: this is a "
             "reach the trust allows, not a workload seen doing it."])


def _pod_identity(c: _Ctx):
    # _check_kiem: an EKS Pod Identity association
    n = c.src_node or {}
    cluster = _cluster_of(n)
    return (f"An EKS Pod Identity association gives ServiceAccount "
            f"{n.get('namespace') or '?'}/{n.get('name') or c.src} role {_last(c.dst)}.",
            ["eks.ListPodIdentityAssociations"],
            [_cmd("eks.ListPodIdentityAssociations", clusterName=cluster,
                  namespace=n.get("namespace"), serviceAccount=n.get("name"))],
            [])


def _static_credential(c: _Ctx):
    # _build_identity_fusion: an admin-capable user with an active key that is unrotated
    # past 90 days or unused past 45, from the credential report
    return (f"User {_last(c.dst)} holds an active long-lived access key that is unrotated or "
            f"unused, and the path treats that key as the way in.",
            ["iam.GetCredentialReport"],
            [_cmd("iam.ListAccessKeys", UserName=_last(c.dst))],
            ["The scan does not know that this key has leaked. The hop stands for the "
             "standing risk of a long-lived key, not for an exposure that was observed."])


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
    (("CAN_READ_DATA", "identity-policy"), lambda c: _bucket(c.dst) is None, _read_store),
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
    # workloads other than an instance
    (("ATTACHED_TO", None), lambda c: _is(c.dst_node, "ECSFargateTask"), _attached_task),
    (("HAS_ROLE", None), lambda c: _is(c.src_node, "ECSFargateTask"), _task_role),
    (("HAS_ROLE", None), lambda c: _is(c.src_node, "KubePod"), _pod_sa),
    (("HAS_ROLE", "lambda-execution-role"), lambda c: True, _lambda_role),
    # what a load balancer forwards to
    (("TARGETS", "l7-elbv2-ip"), lambda c: True, _targets_elbv2_kind(
        "instance", "ec2.DescribeNetworkInterfaces", _BY_ADDRESS)),
    (("TARGETS", "l7-elbv2-ip-fargate"), lambda c: True, _targets_elbv2_kind(
        "Fargate task", "ec2.DescribeNetworkInterfaces", _BY_ADDRESS)),
    (("TARGETS", "l7-elbv2-ip-kube"), lambda c: True, _targets_elbv2_kind(
        "pod", "ec2.DescribeNetworkInterfaces", _BY_ADDRESS)),
    (("TARGETS", "l7-elbv2-alb"), lambda c: True, _targets_elbv2_kind(
        "load balancer", None, "The inner load balancer's own listeners and targets are its own hops.")),
    (("TARGETS", "l7-elbv2-lambda"), lambda c: True, _targets_elbv2_kind(
        "function", None, "The function's resource policy is not part of this hop.")),
    # what a distribution or an API fronts
    (("TARGETS", "l7-cloudfront-s3"), lambda c: True, _cloudfront_s3),
    (("TARGETS", "l7-cloudfront-origin"), lambda c: True, _cloudfront_origin),
    (("TARGETS", "l7-apigateway-lambda"), lambda c: True, _api_backend(1, "function")),
    (("TARGETS", "l7-apigateway-http"), lambda c: True, _api_backend(1, "load balancer")),
    (("TARGETS", "l7-apigatewayv2-lambda"), lambda c: True, _api_backend(2, "function")),
    (("TARGETS", "l7-apigatewayv2-http"), lambda c: True, _api_backend(2, "load balancer")),
    # Kubernetes on EKS
    (("CAN_PRIVESC_TO", "eks-access-entry"), lambda c: True, _eks_access_entry),
    (("CAN_PRIVESC_TO", "k8s-rbac"), lambda c: True, _k8s_rbac),
    (("CAN_ASSUME", "irsa"), lambda c: True, _irsa),
    (("CAN_ASSUME", "irsa-trust"), lambda c: True, _irsa_trust),
    (("CAN_ASSUME", "pod-identity"), lambda c: True, _pod_identity),
    # a long-lived key as the entry
    (("EXPOSED_TO", "static-credential"), lambda c: True, _static_credential),
]

#: A basis the scanner computes at the edge site, and the values it can take there. Each
#: value has a rule above; the test checks that, and that the scanner source still spells
#: each value.
DYNAMIC_BASIS: Dict[Tuple[str, str], Tuple[str, ...]] = {
    ("CAN_ASSUME", "pl"): ("irsa", "irsa-trust", "pod-identity"),
    ("TARGETS", 'f"{basis}-lambda"'): ("l7-apigateway-lambda", "l7-apigatewayv2-lambda"),
    ("TARGETS", 'f"{basis}-http"'): ("l7-apigateway-http", "l7-apigatewayv2-http"),
}

#: Hop edges the AWS scanner writes that have no rule yet, and why. A basis listed here
#: gets the edge's own facts and NO_RULE_TEXT. The test fails on a hop edge in the scanner
#: source that is in neither RULES nor here, so a new edge cannot go unproven unnoticed.
NO_RULE: Dict[Tuple[str, str], str] = {
    ("HAS_ROLE", "ai-execution-role"): "the role is read by a different call for each AI "
                                       "service (SageMaker, Bedrock agents, AgentCore); not traced here",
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
    if edge.get("unreadable"):
        # A layer that could remove this edge was not read; the access model keeps the
        # edge when that happens (fail open), so it is not established
        # (review 2026-11-22 follow-up, PP-1).
        layers = edge["unreadable"]
        names = ", ".join(str(x) for x in layers) if isinstance(layers, (list, tuple)) \
            else str(layers)
        return UNVERIFIED, (f"A layer that could narrow this edge was not read ({names}). "
                            + STRENGTH_MEANING[UNVERIFIED])
    if edge.get("verified") is False:
        return UNVERIFIED, "The edge is recorded with verified=false. " + STRENGTH_MEANING[UNVERIFIED]
    if edge.get("scp_layer") in SCP_GAPS:
        return UNVERIFIED, (f"The edge is recorded with scp_layer={edge['scp_layer']}: the "
                            "organization's service control policies could not be read, so "
                            "this was evaluated without a layer that could have removed it.")
    conf = edge.get("confidence")
    if isinstance(conf, str) and "verify" in conf:
        return UNVERIFIED, f"The scanner labels this edge '{conf}'. " + STRENGTH_MEANING[UNVERIFIED]
    if conf == "exposed-secret":
        return ASSUMED, f"The scanner labels this edge '{conf}'. " + STRENGTH_MEANING[ASSUMED]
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
              nodes: Dict[str, dict], privesc_rules: Sequence[dict] = (),
              scp_statuses: Optional[Dict[str, str]] = None,
              rules: Optional[Sequence] = None) -> dict:
    """``rules`` is the rule table (``RULES``, AWS, by default; another cloud's from
    ``engine/cnapp_pathproof_clouds``)."""
    strength, why = _strength(edge)
    out = {"from": src, "to": dst, "kind": kind or (edge or {}).get("kind") or "",
           "known": edge is not None, "strength": strength, "strength_reason": why,
           "basis": (edge or {}).get("basis"), "facts": _facts(edge),
           "claim": None, "reads": [], "verify": [], "verify_withheld": 0, "limits": [],
           "rule_written": False, "escalation_rules": [],
           "depends_on": _depends_on(edge or {}, scp_statuses or {})}
    if edge is None:
        out["claim"] = ("The path lists this hop, but the stored graph holds no such edge, so "
                        "there is nothing to state about how it was established.")
        return out
    c = _Ctx(src, dst, out["kind"], edge, nodes)
    for (k, basis), applies, rule in (RULES if rules is None else rules):
        if k == c.kind and basis == edge.get("basis") and applies(c):
            claim, reads, verify, limits = rule(c)
            out.update(claim=claim, reads=list(reads), limits=list(limits), rule_written=True,
                       verify=[v for v in verify if v],
                       # a command needing an id the graph does not hold is left out, and counted
                       verify_withheld=sum(1 for v in verify if v is None))
            break
    else:
        out["claim"] = NO_RULE_TEXT
        if strength in (ESTABLISHED, OBSERVED):
            # Nothing written for this hop judges what its properties mean, so it is not
            # counted as firm: the edge is present, its strength was not judged (PP-1).
            out["strength"], out["strength_reason"] = UNVERIFIED, (
                "No proof rule is written for this kind of hop, so its strength was not "
                "judged beyond the edge being present.")
    if any(v.get("region_unstated") for v in out["verify"]):
        out["limits"].append("Run the commands in the region the resource is in: the graph "
                             "does not record it, and without --region the CLI uses your "
                             "default region.")
    unread = _auth_unread(c, nodes)
    if unread and out["strength"] in (ESTABLISHED, OBSERVED):
        out["strength"], out["strength_reason"] = UNVERIFIED, unread
    if c.kind == "CAN_PRIVESC_TO" and edge.get("rules"):
        out["escalation_rules"] = _rules_detail(edge["rules"], privesc_rules)
    return out


_API_BASES = ("l7-apigateway", "l7-apigatewayv2")


def _auth_unread(c, nodes: Dict[str, dict]) -> Optional[str]:
    """Why an API hop is not established, or None. When an API's routes cannot be read,
    the scanner draws its internet edge unconditioned (an unknown posture is never
    hidden) and its backend edges with no auth: the hop exists, and whether a credential
    guards it is not known (review 2026-11-22 follow-up, PP-2)."""
    basis = str(c.edge.get("basis") or "")
    if c.kind == "EXPOSED_TO" and basis in _API_BASES:
        node = nodes.get(c.dst) or {}
        if "auth_posture" not in node:
            return ("The API's auth posture was not read, so whether its routes need a "
                    "credential is not known. " + STRENGTH_MEANING[UNVERIFIED])
    if c.kind == "TARGETS" and basis.startswith(_API_BASES) and c.edge.get("auth") is None:
        return ("The edge carries no auth posture: it was drawn from the integrations "
                "alone. " + STRENGTH_MEANING[UNVERIFIED])
    return None


CROWN_NOT_RECORDED = ("The scan marked this resource as a crown jewel. The graph records the "
                      "mark, not a classification of what the resource holds.")


def _words(tokens) -> str:
    return ", ".join(str(t).replace("_", " ").lower() for t in tokens)


def _crown(node: dict) -> dict:
    """Why the scan calls this node a crown jewel, from the basis the node records. A node
    from before the basis was recorded says only that it is marked."""
    basis = node.get("crown_basis")
    out = {"basis": basis or "crown_jewel", "data_categories": [], "contents_established": False}
    if basis == "macie":
        score = node.get("sensitivity")
        bits = ["Amazon Macie classifies this bucket as holding sensitive data"
                + (f" (sensitivity score {score})." if score is not None else
                   ", on a sensitive-data finding.")]
        cats = list(node.get("data_categories") or [])
        state = node.get("macie_findings")
        if cats:
            n = node.get("classification_findings")
            bits.append(f"Its findings report {_words(cats)}"
                        + (f", across {n} finding{'' if n == 1 else 's'}." if n else "."))
            types, total = list(node.get("data_types") or []), node.get("data_types_total") or 0
            if types:
                more = total - len(types)
                bits.append(f"Detected types: {_words(types)}"
                            + (f", and {more} more." if more > 0 else "."))
            if state == "partial":
                bits.append("Only the first findings were read, so this list is a lower bound.")
            out.update(data_categories=cats, contents_established=True)
        elif state == "not_read":
            bits.append("Which kinds of data it holds is not established: Macie's findings "
                        "could not be read.")
        elif state in ("read", "partial"):
            bits.append("No unarchived classification finding names this bucket, so which "
                        "kinds of data it holds is not established.")
        out["statement"] = " ".join(bits)
    elif basis == "tag":
        out["statement"] = (f"Marked sensitive by its own tag ({node.get('crown_tag') or 'tag not recorded'}). "
                            "A tag is the owner's statement about the resource; nothing read "
                            "its contents.")
    elif basis == "secret":
        out["statement"] = ("A secret that a principal on this path can read. It is a crown "
                            "jewel because of what a secret is, not because its value was read.")
    elif basis == "ai-data":
        out["statement"] = ("An AI resource that stores data of its own. Nothing classified "
                            "what that data is.")
    else:
        out["statement"] = CROWN_NOT_RECORDED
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
        return {"node": node_id, "kind": kind, **_crown(node)}
    return {"node": node_id, "kind": kind, "basis": None,
            "statement": f"The path ends here as a {terminal_kind or 'terminal'}; the graph "
                         "records no crown-jewel mark on the node."}


def prove_path(path: dict, graph: Optional[dict], privesc_rules: Sequence[dict] = (),
               scp_statuses: Optional[Dict[str, str]] = None,
               rules: Optional[Sequence] = None) -> dict:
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
                              privesc_rules, scp_statuses, rules))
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
        # hops reached without a layer that could have removed them
        "hops_with_gap": sum(1 for h in hops if any(d["gap"] for d in h["depends_on"])),
        "weakest_hop": weakest,
        "weakest_strength": hops[weakest]["strength"] if weakest is not None else None,
        "terminal_basis": _terminal(path.get("terminal") or (nodes_path[-1] if nodes_path else ""),
                                    nodes.get(path.get("terminal")), path.get("terminal_kind") or ""),
        "graph_held": graph is not None,
    }


def prove_paths(paths: Sequence[dict], graph: Optional[dict],
                privesc_rules: Sequence[dict] = (),
                scp_statuses: Optional[Dict[str, str]] = None,
                rules: Optional[Sequence] = None) -> List[dict]:
    return [prove_path(p, graph, privesc_rules, scp_statuses, rules) for p in paths or []]
