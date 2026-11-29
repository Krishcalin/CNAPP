#!/usr/bin/env python3
"""k8s_checks.py — the Kubernetes posture checks for any cluster (Phase 1, Kubernetes
slice 2, of docs/MULTICLOUD_ROADMAP.md: "the KSPM port").

The EKS scanner's KSPM-01..07 read one cloud's clusters and stay as they are; these read
any cluster through ``engine/k8s_source`` and decide with ``engine/k8s_core``, the same
functions EKS uses. They cover RBAC, service accounts, Pod Security, admission, network
policy, secrets in the environment and the default namespace, and each cites the CIS
Kubernetes Benchmark recommendation it decides (``engine/k8s_cis``, edition 2.0) next to
the four frameworks every check carries. The few that genuinely decide a DISA Kubernetes
STIG rule cite it too (``engine/cnapp_stig_map``, the Kubernetes STIG V2R6).

NEVER FALSE-CLEAN. A check whose reads did not all complete reports NOT EVALUATED and
reaches the coverage ledger, naming the refused grant when there was one. A check with
nothing to look at reports INFO, never PASS. Where the API cannot settle a question (a
namespace with no visible admission control may still have a cluster-wide default the API
does not show) the row is WARN and says so.

WHAT IS LEFT OUT. The system namespaces (``kube-*``) run the control plane and are
excluded from workload findings, as on EKS; so are the RBAC grants Kubernetes creates and
reconciles itself, which an operator cannot remove. Which grants those are is read from a
table of what Kubernetes ships (``engine/k8s_rbac_defaults``): a ``system:`` name or the
``kubernetes.io/bootstrapping: rbac-defaults`` label on a binding exempts nothing.

A grant that a binding Kubernetes does NOT ship gives a system namespace's service account
is not a FAIL (a component installed there is expected to hold grants, and the API does
not say which is one), and it is not passed in silence: it is a WARN row marked NOT
EVALUATED that names the binding, the role and the account (K-3, ``_system_account_row``).

Pure: no I/O.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional, Set, Tuple

from engine import aws_checkdef as D
from engine import aws_perm_ledger, cnapp_stig_map, k8s_cis, k8s_kiem, k8s_unused
from engine import cnapp_finding
from engine import k8s_core as C
from engine import k8s_adapters, k8s_inventory, k8s_kubearmor, k8s_nodes, k8s_rbac_defaults
from engine import k8s_runner_checks
from engine.k8s_source import RESOURCES, ClusterInfo, Collection
from engine.k8s_source import resource as k8s_source_resource

# The four frameworks, as the EKS checks that decide the same things carry them.
_ANON = {"PCI-DSS": "7.1.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-3"}
_ADMIN = {"PCI-DSS": "7.1.2", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-6(1)"}
_LEAST = {"PCI-DSS": "7.1.2", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-6"}
_HARDEN = {"PCI-DSS": "2.2.6", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "CM-7"}
_NETWORK = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.6", "NIST": "SC-7"}
_SECRET = {"PCI-DSS": "3.4", "HIPAA": "164.312(a)(2)(iv)", "SOC2": "CC6.1", "NIST": "SC-28"}
# Inactive identities, as the AWS check that decides the same thing (IAM-08) carries them.
_INACTIVE = {"PCI-DSS": "8.2.6", "HIPAA": "164.312(a)(2)(i)", "SOC2": "CC6.1",
             "NIST": "AC-2(3)"}

_RBAC = ("clusterroles", "clusterrolebindings", "roles", "rolebindings")
_WHY = {
    "namespaces": "Lists namespaces, to find the workloads' namespaces and their Pod "
                  "Security labels; without it every per-namespace check is unevaluated.",
    "pods": "Lists pods to read their specs (security context, volumes, ports, "
            "environment); no pod logs, exec or Secret values are read.",
    "serviceaccounts": "Lists service accounts to see which mount an API token "
                       "automatically; no token is read.",
    "networkpolicies": "Lists NetworkPolicies, to see which namespaces have any and "
                       "which deny by default.",
    "clusterroles": "Lists ClusterRoles, to compute what each binding actually grants.",
    "clusterrolebindings": "Lists ClusterRoleBindings, to see who holds cluster-wide grants.",
    "roles": "Lists Roles, to compute what each namespaced binding grants.",
    "rolebindings": "Lists RoleBindings, to see who holds grants inside each namespace.",
    "validatingwebhookconfigurations": "Lists validating webhooks, to see whether any "
                                       "fail-closed policy engine admits pods.",
    "nodes": "Lists nodes, to read each one's name and spec.providerID (which cloud "
             "instance it is); no kubelet endpoint (nodes/proxy) is read.",
}


_WHY["securitycontextconstraints"] = ("Lists OpenShift security context constraints, to "
                                      "see which let a pod run privileged, on the host or "
                                      "as root, and who may use them.")


def _perms(reads) -> Tuple[D.Perm, ...]:
    return tuple(D.Perm(f"list {k8s_source_resource(n).resource}", _WHY[n],
                        provider="kubernetes") for n in reads)


#: check id -> the one distribution it runs on. On any other cluster it is not run: one
#: INFO row says so, and the coverage ledger is untouched (refused, never a gap; §6.5).
DISTRO_ONLY: Dict[str, str] = {"K8S-OCP-01": "openshift", "K8S-OCP-02": "openshift",
                               "K8S-OCP-03": "openshift"}
_SCC = ("securitycontextconstraints",) + _RBAC
_SCC_STEPS = (
    "See who can use the constraint: oc adm policy who-can use scc <NAME>.",
    "Remove the broad group: oc adm policy remove-scc-from-group <NAME> <GROUP>, or delete "
    "the binding that grants 'use' on it.",
    "Grant the constraint to the one service account that needs it: oc adm policy "
    "add-scc-to-user <NAME> -z <SERVICE-ACCOUNT> -n <NAMESPACE>.",
    "Re-scan and confirm the constraint is no longer broadly held.",
)


def _scc_def(cid, severity, compliance, what, impact):
    return _def(
        cid, "K8S-OPENSHIFT", severity, None, compliance, _SCC,
        "kubectl patch securitycontextconstraints <SCC> --type=json "
        "-p '[{\"op\":\"remove\",\"path\":\"/groups/<INDEX>\"}]'",
        f"An OpenShift security context constraint that allows {what} can be used by "
        f"everyone, or by every service account. OpenShift admits a pod under the most "
        f"permissive constraint its creator or its service account may use. So a broad "
        f"grant means any workload can ask for it. A constraint is held through its own "
        f"groups and users lists, or through an RBAC rule that grants 'use' on it.",
        impact, _SCC_STEPS)


#: check id -> the reads it needs. A gap in any of them makes it NOT EVALUATED.
READS: Dict[str, Tuple[str, ...]] = {}

#: check id -> the DISA Kubernetes STIG rule it owns (P0.9). Read from the mapping, never
#: typed, so a check can only carry a STIG id the mapping records it as deciding.
_STIG_HOMES = cnapp_stig_map.homes()


def _def(cid, section, severity, cis, compliance, reads, remediation, risk, impact, steps):
    READS[cid] = tuple(reads)
    comp = dict(compliance, **({k8s_cis.FRAMEWORK: cis} if cis else {}))
    if cid in _STIG_HOMES:
        comp[cnapp_stig_map.FRAMEWORK_K8S] = _STIG_HOMES[cid]
    return D.CheckDef(id=cid, section=section, severity=severity, compliance=comp,
                      remediation=remediation, risk=risk, impact=impact, steps=tuple(steps),
                      permissions=_perms(reads), provider="kubernetes")


_PRIVILEGE_STEPS = (
    "List who holds the grant: kubectl get clusterrolebindings,rolebindings -A -o wide.",
    "Remove the binding, or bind a role that grants only what the subject needs.",
    "Re-scan and confirm the subject no longer appears.",
)
_POD_STEPS = (
    "Find the workload that owns the pod (kubectl get pod <POD> -n <NS> -o "
    "jsonpath='{.metadata.ownerReferences}').",
    "Change the setting in the workload's pod template and roll it out.",
    "Enforce it for the namespace with Pod Security, so the next pod cannot go back to "
    "the old setting: "
    "kubectl label namespace <NS> pod-security.kubernetes.io/enforce=restricted.",
)


def _grant(cid, cis, what, resource_desc, severity, remediation, extra=""):
    return _def(
        cid, "K8S-RBAC", severity, cis, _LEAST, _RBAC, remediation,
        f"A subject outside the Kubernetes system components can {what}. {extra}"
        f"RBAC only adds permissions. So one binding to a role with a matching rule is "
        f"enough, whether the role is cluster-wide or bound in one namespace. A token "
        f"stolen from that subject carries the same grant.",
        f"Whoever holds the subject's credentials can {resource_desc}.",
        _PRIVILEGE_STEPS)


DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    _scc_def("K8S-OCP-01", "HIGH", _HARDEN, "privileged containers",
             "Any workload can run a privileged container. A privileged container has the "
             "node's devices and kernel. So a compromised pod becomes a compromised node."),
    _scc_def("K8S-OCP-02", "HIGH", _HARDEN,
             "the host's network or process namespaces, host directories, every volume "
             "type or every Linux capability",
             "Any workload can see the node's processes and traffic, or mount its "
             "filesystem. From there it can reach other pods' data and credentials."),
    _scc_def("K8S-OCP-03", "MEDIUM", _HARDEN, "running as any user id, root included",
             "Any workload can run as root inside its container. This removes the "
             "protection that OpenShift's assigned user ids give against a container "
             "escape."),
    _def("K8S-RBAC-01", "K8S-RBAC", "HIGH", None, _ANON, _RBAC,
         "kubectl delete clusterrolebinding <BINDING>",
         "A role is bound to system:anonymous, system:unauthenticated or "
         "system:authenticated. The first two mean every request that presents no "
         "credential at all. The third means every identity the cluster accepts, from any "
         "configured authenticator. Whatever the role grants is granted to all of them. "
         "If anonymous authentication is on, it is also granted to anyone who can reach "
         "the API server.",
         "Anyone who can reach the API server, or anyone with any valid credential, "
         "receives the role.",
         ("Delete the binding, or replace the group with the specific users or groups "
          "that need the role.",
          "If no anonymous access is intended, run the API server with "
          "--anonymous-auth=false.",
          "Re-scan and confirm no binding names these groups.")),
    _def("K8S-RBAC-02", "K8S-RBAC", "HIGH", "5.1.1", _ADMIN, _RBAC,
         "kubectl delete clusterrolebinding <BINDING>",
         "A ClusterRoleBinding gives a subject cluster-admin, or a role that grants every "
         "verb on every resource. That is full control of the cluster: every Secret, "
         "every workload, every RBAC object and, through privileged pods, every node. If "
         "the holder is compromised, the whole cluster is compromised, and nothing is "
         "left to limit the damage.",
         "Full control of the cluster, its secrets and its nodes.",
         ("Confirm who needs cluster-wide administration. Most automation needs a "
          "namespaced role.",
          "Replace the binding with a narrower role, bound in the namespaces it is needed in.",
          "Re-scan and confirm only the intended subjects remain.")),
    _grant("K8S-RBAC-03", "5.1.2", "read Secrets (get, list or watch)",
           "read every Secret in the namespaces the grant covers", "HIGH",
           "kubectl create role secret-reader --verb=get --resource=secrets "
           "--resource-name=<NAME> -n <NS>",
           "list secrets returns their values, not only their names, so this is a read "
           "of every credential the namespace holds. "),
    _def("K8S-RBAC-04", "K8S-RBAC", "MEDIUM", "5.1.3", _LEAST, _RBAC,
         "kubectl edit clusterrole <ROLE>",
         "A Role or ClusterRole uses '*' for its API groups, resources or verbs. A "
         "wildcard grants whatever exists, including resource types and verbs added "
         "later by a CRD or an upgrade. So what the role allows cannot be reviewed from "
         "the role itself, and it grows without anyone changing the role.",
         "The role gains every new resource type and verb in the cluster, without any "
         "warning.",
         ("Replace each '*' with the API groups, resources and verbs the role's users need.",
          "Bind the narrowed role and remove the wildcard one.",
          "Re-scan and confirm the role no longer appears.")),
    _grant("K8S-RBAC-05", "5.1.4", "create pods, directly or through a workload controller",
           "run any image, with any service account in the namespace, and mount its "
           "token", "MEDIUM",
           "kubectl create role deployer --verb=get,list --resource=pods -n <NS>",
           "Whoever creates a pod chooses what runs and with which service account. A pod "
           "can mount any service account in its namespace and so act with that account's "
           "grants. Writing a Deployment, DaemonSet, StatefulSet, ReplicaSet, Job, CronJob "
           "or ReplicationController is the same choice, because the controller creates "
           "the pod from its template. Updating a running pod changes the image that runs "
           "with its account. "),
    _grant("K8S-RBAC-06", "5.1.8", "bind, escalate or impersonate",
           "grant themselves any role, or act as any user, group or service account",
           "HIGH",
           "kubectl edit clusterrole <ROLE>",
           "bind and escalate let a subject create or edit a binding to a role with more "
           "than it holds. The impersonate verb lets it act as anyone. Each is a way to "
           "reach cluster-admin. "),
    _grant("K8S-RBAC-07", "5.1.9", "create PersistentVolumes",
           "create a hostPath volume and mount the node's filesystem", "MEDIUM",
           "kubectl create clusterrole pv-reader --verb=get,list "
           "--resource=persistentvolumes",
           "A PersistentVolume can name a hostPath, so creating one is a way to mount a "
           "node's filesystem into a pod without the pod spec ever asking for hostPath. "),
    _grant("K8S-RBAC-08", "5.1.10", "use the nodes/proxy subresource",
           "run commands on every node's kubelet", "HIGH",
           "kubectl edit clusterrole <ROLE>",
           "nodes/proxy reaches the kubelet API directly. Through it a GET can execute "
           "in any container on the node, and the kubelet's actions leave no record in "
           "the API server's audit log. "),
    _grant("K8S-RBAC-09", "5.1.11", "approve CertificateSigningRequests",
           "issue a client certificate for any user or group the signer allows, "
           "system:masters included", "HIGH",
           "kubectl edit clusterrole <ROLE>",
           "Approving a CSR issues a client certificate, and a certificate is a credential "
           "the cluster cannot revoke before it expires. "),
    _grant("K8S-RBAC-10", "5.1.12", "create, change or delete admission webhook "
           "configurations",
           "disable admission policy, or send every request to a server they control",
           "HIGH",
           "kubectl edit clusterrole <ROLE>",
           "Admission webhooks see, and can change, every object they match. Whoever "
           "edits their configuration can remove a policy engine or add their own. "),
    _grant("K8S-RBAC-11", "5.1.13", "create service account tokens",
           "create a token for any service account in scope and act with its grants",
           "HIGH",
           "kubectl edit clusterrole <ROLE>",
           "serviceaccounts/token creates a new credential whenever it is asked, for an "
           "account the caller chooses. "),
    _def("K8S-SA-01", "K8S-SA", "MEDIUM", "5.1.6", _LEAST, ("serviceaccounts",),
         "kubectl patch serviceaccount default -n <NS> -p "
         "'{\"automountServiceAccountToken\": false}'",
         "A namespace's default service account does not turn off token automounting. "
         "Every pod that names no service account runs as the default one. Every "
         "such pod gets an API token mounted into its filesystem, whether it calls the "
         "API or not. One code-execution bug in any of them gives that token to the "
         "attacker.",
         "Every pod without an explicit service account carries an API token.",
         ("Set automountServiceAccountToken: false on the default service account.",
          "Give the workloads that call the API their own service account, with the "
          "token mounted explicitly.",
          "Re-scan and confirm the namespace no longer appears.")),
    _def("K8S-SA-02", "K8S-SA", "LOW", "5.1.5", _LEAST, ("pods",),
         "kubectl create serviceaccount <NAME> -n <NS>",
         "A pod runs as its namespace's default service account. Everything granted to "
         "the default account, by anyone and for any reason, is granted to every pod "
         "that uses it. So permissions meant for one workload build up on all of them. "
         "Nothing about the pod says what it was meant to be allowed.",
         "Grants made to the default account reach every pod that uses it.",
         ("Create a service account for the workload.",
          "Set serviceAccountName in the workload's pod template and roll it out.",
          "Re-scan and confirm the pod no longer runs as default.")),
    _def("K8S-POD-01", "K8S-POD", "HIGH", "5.2.2", _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>",
         "A container runs privileged. A privileged container has every capability and "
         "access to every device on the node, with no seccomp or AppArmor confinement. "
         "To break out to the node from it, an attacker only needs to mount the host's "
         "disk. No kernel bug is needed.",
         "Code in the container controls the node it runs on.",
         ("Set securityContext.privileged: false in the pod template.",) + _POD_STEPS[1:]),
    _def("K8S-POD-02", "K8S-POD", "HIGH", "5.2.3", _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>",
         "A pod shares the node's process ID namespace (hostPID). Its containers see "
         "every process on the node, including other pods' and the kubelet's. They can "
         "read the environment and command lines of those processes. With ptrace or a "
         "matching UID they can attach to them.",
         "The pod can inspect and interfere with every process on the node.",
         ("Remove hostPID: true from the pod template.",) + _POD_STEPS[1:]),
    _def("K8S-POD-03", "K8S-POD", "MEDIUM", "5.2.4", _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>",
         "A pod shares the node's IPC namespace (hostIPC). Its containers can reach the "
         "shared memory and message queues of every other process on the node. This "
         "can expose data that other workloads assumed was private to them. It also "
         "lets the pod interfere with those workloads.",
         "The pod can read and write other processes' shared memory.",
         ("Remove hostIPC: true from the pod template.",) + _POD_STEPS[1:]),
    _def("K8S-POD-04", "K8S-POD", "HIGH", "5.2.5", _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>",
         "A pod uses the node's network namespace (hostNetwork). It binds the node's "
         "ports and sees all of its traffic. It reaches services listening on localhost "
         "(the kubelet among them) and the cloud metadata endpoint. No NetworkPolicy "
         "applies to it.",
         "The pod is on the node's network, outside every NetworkPolicy.",
         ("Remove hostNetwork: true from the pod template.",) + _POD_STEPS[1:]),
    _def("K8S-POD-05", "K8S-POD", "MEDIUM", "5.2.6", _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>",
         "A container sets allowPrivilegeEscalation: true, so a process inside it can "
         "gain more privileges than its parent through setuid binaries or file "
         "capabilities. That turns first access as an unprivileged user in the container "
         "into root in the container. Root in the container is the starting point for "
         "most escapes.",
         "An unprivileged process in the container can become root.",
         ("Set securityContext.allowPrivilegeEscalation: false.",) + _POD_STEPS[1:]),
    _def("K8S-POD-06", "K8S-POD", "MEDIUM", "5.2.7", _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>",
         "A container may run as root. Neither it nor its pod sets runAsNonRoot: true, "
         "and it names no non-zero runAsUser. So it runs as whatever user the image "
         "chose, usually root. Root in a container is root on the node for anything the "
         "container can reach: a mounted volume, a kernel bug, a misconfigured device.",
         "After a container escape, the attacker is root on the node.",
         ("Set runAsNonRoot: true and a non-zero runAsUser in the pod's security context.",)
         + _POD_STEPS[1:]),
    _def("K8S-POD-07", "K8S-POD", "LOW", "5.2.8", _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>",
         "A container does not drop NET_RAW. Container runtimes grant it by default. "
         "It lets a process build raw packets, which allows spoofing and ARP and DNS "
         "poisoning of neighbouring pods on the same node. Almost no application needs "
         "it. That is why Pod Security's restricted profile requires dropping it.",
         "The container can spoof traffic to neighbouring pods on the node.",
         ("Add capabilities.drop: [\"ALL\"] (or at least NET_RAW) to the container.",)
         + _POD_STEPS[1:]),
    _def("K8S-POD-08", "K8S-POD", "MEDIUM", "5.2.9", _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>",
         "A container adds Linux capabilities beyond NET_BIND_SERVICE. Each capability "
         "is a part of root's power. SYS_ADMIN alone is close to all of it, SYS_PTRACE "
         "reaches other processes and NET_ADMIN changes the network. The finding names which "
         "were added, so the ones the workload does not need can be dropped.",
         "The container holds part of root's power over the node.",
         ("Remove the capabilities from capabilities.add that the workload does not need.",)
         + _POD_STEPS[1:]),
    _def("K8S-POD-09", "K8S-POD", "HIGH", "5.2.10", _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>",
         "A Windows container runs as a HostProcess container. A HostProcess container "
         "runs directly on the Windows node, with the node's network and filesystem and "
         "any user it names, including SYSTEM. It is not isolated from the node in any "
         "way. This makes it the Windows equivalent of a privileged pod.",
         "Code in the container runs on the Windows node itself.",
         ("Remove windowsOptions.hostProcess: true unless the workload is node "
          "infrastructure.",) + _POD_STEPS[1:]),
    _def("K8S-POD-10", "K8S-POD", "HIGH", "5.2.11", _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>",
         "A pod mounts a hostPath volume. A path on the node, mounted into the pod, can "
         "expose the kubelet's credentials, the container runtime's socket or the "
         "node's root filesystem. With write access, a pod can place files that the node "
         "will execute. The finding names the paths.",
         "The pod reads, and perhaps writes, the node's filesystem.",
         ("Replace the hostPath with a PersistentVolumeClaim or an emptyDir.",)
         + _POD_STEPS[1:]),
    _def("K8S-POD-11", "K8S-POD", "MEDIUM", "5.2.12", _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>",
         "A container binds a hostPort. The port is opened on the node itself, outside "
         "the Service and NetworkPolicy model. It is reachable from wherever the node "
         "is reachable. It also limits the pod to nodes where the port is free, which "
         "schedulers and reviewers both tend to forget.",
         "The container is reachable on the node's own address, bypassing NetworkPolicy.",
         ("Remove hostPort and expose the container through a Service.",)
         + _POD_STEPS[1:]),
    _def("K8S-POD-12", "K8S-POD", "LOW", "5.6.2", _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>",
         "A container runs without a seccomp profile. Neither RuntimeDefault nor a "
         "Localhost profile is set on it or its pod. So it runs Unconfined and can make "
         "every system call, including the rarely used ones that most kernel "
         "exploits depend on.",
         "Every system call, and every kernel bug behind one, is reachable.",
         ("Set securityContext.seccompProfile.type: RuntimeDefault on the pod.",)
         + _POD_STEPS[1:]),
    _def("K8S-ADM-01", "K8S-ADMISSION", "HIGH", "5.2.1", _HARDEN,
         ("namespaces", "validatingwebhookconfigurations"),
         "kubectl label namespace <NS> pod-security.kubernetes.io/enforce=baseline",
         "No admission control over pods is visible. No namespace outside the system "
         "ones carries a Pod Security enforce label, and no validating webhook that "
         "fails closed matches pod creation. Without one, every setting the pod checks "
         "look for depends on each team following the rules, and a pod that breaks them "
         "is admitted.",
         "Nothing stops a privileged pod from being admitted.",
         ("Label each application namespace with pod-security.kubernetes.io/enforce=baseline "
          "(or restricted).",
          "Or run a policy engine whose webhook fails closed.",
          "Re-scan and confirm the cluster passes.")),
    _def("K8S-PSA-01", "K8S-ADMISSION", "MEDIUM", None, _HARDEN,
         ("namespaces", "validatingwebhookconfigurations"),
         "kubectl label namespace <NS> pod-security.kubernetes.io/enforce=baseline",
         "A namespace has no admission control that this scan can see. Pod Security "
         "enforces nothing there, or the namespace has no enforce label and no "
         "fail-closed webhook selects it. A cluster-wide Pod Security default would "
         "not be visible through "
         "the API, so an unlabelled namespace is a warning, and one set to privileged is "
         "a failure.",
         "Pods in the namespace are admitted whatever they ask for.",
         ("Label the namespace with pod-security.kubernetes.io/enforce=baseline (or "
          "restricted).",
          "Check what would be refused first: kubectl label --dry-run=server --overwrite "
          "namespace <NS> pod-security.kubernetes.io/enforce=baseline.",
          "Re-scan and confirm the namespace passes.")),
    _def("K8S-NET-01", "K8S-NETWORK", "MEDIUM", "5.3.2", _NETWORK,
         ("namespaces", "networkpolicies"),
         "kubectl apply -n <NS> -f default-deny.yaml",
         "A namespace has no NetworkPolicy at all. Kubernetes lets every pod reach every "
         "other pod in the cluster by default. So any compromised pod anywhere can "
         "connect to the workloads in this namespace, and they can connect to anything "
         "else. Nothing in the cluster's own configuration stops it.",
         "Every pod in the cluster can reach the namespace's workloads.",
         ("Apply a default-deny NetworkPolicy to the namespace.",
          "Add policies that allow the traffic the workloads need.",
          "Re-scan and confirm the namespace passes.")),
    _def("K8S-NET-02", "K8S-NETWORK", "LOW", None, _NETWORK,
         ("namespaces", "networkpolicies"),
         "kubectl apply -n <NS> -f default-deny.yaml",
         "A namespace's NetworkPolicies do not deny by default in both directions. "
         "Policies that only allow specific traffic leave the pods they do not select "
         "open. They also leave egress unrestricted unless a policy names it. A "
         "default-deny policy (an empty podSelector with no rules) is what makes every "
         "allow intentional.",
         "Pods the policies do not select accept and send any traffic.",
         ("Apply a NetworkPolicy with podSelector: {} and policyTypes [Ingress, Egress].",
          "Allow the needed traffic explicitly.",
          "Re-scan and confirm the namespace passes.")),
    _def("K8S-SEC-01", "K8S-SECRETS", "MEDIUM", "5.4.1", _SECRET, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>",
         "A container takes a Secret as environment variables. Environment variables are "
         "read by every child process, written to crash dumps and debug output, and "
         "shown by tools that inspect processes. A Secret mounted as a file is read "
         "only by what opens it, and is updated in place when the Secret changes.",
         "The Secret's value reaches every place the process environment is copied to.",
         ("Mount the Secret as a volume and read it from the file.",)
         + _POD_STEPS[1:2] + ("Re-scan and confirm the pod passes.",)),
    _def("K8S-NS-01", "K8S-NAMESPACE", "LOW", "5.6.4", _HARDEN, ("pods",),
         "kubectl create namespace <NS>",
         "A workload runs in the default namespace. Everything that was created without "
         "a namespace is placed there. So it collects unrelated workloads under one set of "
         "RBAC grants, quotas and network policies. It is also the namespace least likely "
         "to have any of them.",
         "The workload shares its boundary with whatever else was created by default.",
         ("Create a namespace for the workload and deploy it there.",
          "Delete the copy in default, and re-scan.")),
    # ── workload hygiene (the Cluster Overview's tiles) ──────────────────────────────
    # The fields are Kubernetes' Pod reference: a container's readinessProbe ("Container
    # will be removed from service endpoints if the probe fails") and livenessProbe
    # ("Container will be restarted if the probe fails"), its resources.limits, its
    # securityContext.readOnlyRootFilesystem (false when unset), its image (Kubernetes
    # "assumes you mean the tag latest" when none is given), and a pod's
    # metadata.ownerReferences. Probes are judged on containers only: init containers may
    # not have them. No CIS or STIG number is claimed for any of these.
    _def("K8S-WL-01", "K8S-WORKLOAD", "LOW", None, _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>  # add readinessProbe to each container",
         "A container has no readiness probe. Kubernetes then sends it traffic as soon as "
         "it starts, before it can answer, and keeps sending traffic to it when it stops "
         "answering. Requests fail during every start and every hang, and nothing takes "
         "the container out of its Service on its own.",
         "Requests reach a container that cannot answer them.",
         ("Add a readinessProbe (httpGet, tcpSocket or exec) to each container in the "
          "workload's pod template.",) + _POD_STEPS[1:2] + ("Re-scan and confirm the pod "
                                                            "passes.",)),
    _def("K8S-WL-02", "K8S-WORKLOAD", "LOW", None, _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>  # add livenessProbe to each container",
         "A container has no liveness probe. A process that hangs, deadlocks or stops "
         "serving while still running is never restarted by Kubernetes. It stays in place, "
         "holding its resources, until someone notices.",
         "A hung container is not restarted.",
         ("Add a livenessProbe to each container in the workload's pod template.",)
         + _POD_STEPS[1:2] + ("Re-scan and confirm the pod passes.",)),
    _def("K8S-WL-03", "K8S-WORKLOAD", "MEDIUM", None, _HARDEN, ("pods",),
         "kubectl set image deployment/<NAME> <CONTAINER>=<IMAGE>@sha256:<DIGEST> -n <NS>",
         "A container's image is referenced by the :latest tag, or by no tag, which "
         "Kubernetes reads as :latest. The tag can point at a different image tomorrow, "
         "so the code a restarted pod runs is whatever was pushed last. A pushed image, "
         "good or bad, reaches the cluster with no deployment, and a rollback has nothing "
         "fixed to go back to.",
         "What runs is decided by the registry, not by the workload's definition.",
         ("Reference the image by digest (image@sha256:...) or by a version tag.",)
         + _POD_STEPS[1:2] + ("Re-scan and confirm the pod passes.",)),
    _def("K8S-WL-04", "K8S-WORKLOAD", "LOW", None, _HARDEN, ("pods",),
         "kubectl edit deployment <NAME> -n <NS>  # securityContext.readOnlyRootFilesystem: true",
         "A container's root filesystem is writable: securityContext.readOnlyRootFilesystem "
         "is not true. Code that gets into the container can change its binaries and "
         "configuration, or drop tools, and the change lasts until the container is "
         "replaced.",
         "An intruder can change what the container runs.",
         ("Set securityContext.readOnlyRootFilesystem: true, and mount an emptyDir for any "
          "path the application must write.",) + _POD_STEPS[1:2]
         + ("Re-scan and confirm the pod passes.",)),
    _def("K8S-WL-05", "K8S-WORKLOAD", "LOW", None, _HARDEN, ("pods",),
         "kubectl set resources deployment <NAME> -n <NS> --limits=cpu=<CPU>",
         "A container has no CPU limit. A busy or compromised process, a crypto miner "
         "dropped into it for example, can use every core the node has. Every other pod on "
         "that node slows down with it, so one container becomes a way to deny service to "
         "its neighbours, and the cost shows up nowhere near its cause.",
         "One container can starve the others on its node of CPU.",
         ("Set resources.limits.cpu for each container.",) + _POD_STEPS[1:2]
         + ("Re-scan and confirm the pod passes.",)),
    _def("K8S-WL-06", "K8S-WORKLOAD", "LOW", None, _HARDEN, ("pods",),
         "kubectl set resources deployment <NAME> -n <NS> --limits=memory=<MEMORY>",
         "A container has no memory limit. A leak, a large request or an attack can use "
         "the node's memory until the kernel starts killing processes to free some. The "
         "processes it picks can belong to other pods on the same node, so one container's "
         "problem takes down workloads that did nothing wrong.",
         "One container can exhaust its node's memory.",
         ("Set resources.limits.memory for each container.",) + _POD_STEPS[1:2]
         + ("Re-scan and confirm the pod passes.",)),
    _def("K8S-WL-07", "K8S-WORKLOAD", "LOW", None, _HARDEN, ("pods",),
         "kubectl create deployment <NAME> --image=<IMAGE> -n <NS>",
         "A pod runs with no controller: it names no owner in metadata.ownerReferences. "
         "Nothing recreates it when it dies or its node goes away, and nothing rolls a "
         "fix out to it. It was often started by hand, and its definition may exist "
         "nowhere else.",
         "The pod is not restored after a failure and not updated with its workload.",
         ("Run it as a Deployment, StatefulSet or Job instead.",
          "Delete the standalone pod, and re-scan.")),
    # Kubernetes slice 3: KIEM — who can become cluster-admin, and which workloads carry
    # that reach. No single CIS recommendation covers an escalation PATH (the primitives
    # it is built from are cited by K8S-RBAC-05..11), so these carry the four frameworks
    # alone, like K8S-RBAC-01 and K8S-PSA-01.
    _def("K8S-KIEM-01", "K8S-KIEM", "HIGH", None, _LEAST, _RBAC,
         "kubectl get clusterrolebindings,rolebindings -A -o wide",
         "A subject outside the Kubernetes system components holds an escalation "
         "primitive. The primitives are: binding or escalating roles, impersonating "
         "identities, creating "
         "pods or writing the workload controllers that create them, replacing a running "
         "pod's image, running commands in pods, injecting ephemeral containers, reading "
         "or rewriting Secrets, creating service-account token Secrets, creating "
         "service-account tokens, reaching the kubelet API, approving certificate "
         "requests, writing admission webhooks, or creating host-mounting "
         "PersistentVolumes. Each is a documented way to go from a narrow grant to full "
         "control of the cluster. So the subject is in effect cluster-admin whether or "
         "not any binding says so, and so is a token stolen from it. A group that is a "
         "population (every service account, a namespace's, every node) is such a "
         "subject, and every member holds what the group holds.",
         "Whoever holds the subject's credentials can become cluster-admin.",
         _PRIVILEGE_STEPS),
    _def("K8S-KIEM-02", "K8S-KIEM", "HIGH", None, _LEAST,
         _RBAC + ("pods", "serviceaccounts"),
         "kubectl get pod <POD> -n <NS> -o jsonpath='{.spec.serviceAccountName}'",
         "A workload pod runs as a service account that can reach cluster-admin, either "
         "because the account holds it directly or because it holds an escalation "
         "primitive. The pod mounts that account's token by default. So code execution "
         "in the pod gets everything the account can reach and takes control of the "
         "cluster, with no further credential needed. Code execution can come through "
         "an exploitable service, a supply-chain image or a weak secret.",
         "Compromising the pod gives control of the whole cluster.",
         ("Give the workload a service account limited to what it needs, not one that can "
          "reach cluster-admin (kubectl set serviceaccount deployment/<NAME> <SA> -n <NS>).",
          "Remove the escalating grant from the old account, or set "
          "automountServiceAccountToken: false where the token is not needed.",
          "Re-scan and confirm the pod no longer runs as an escalating account.")),
    # The RBAC reads are K8S-WI-01's as well: its rows are built with the identity graph
    # (k8s_kiem.analyze), which needs them, and that graph is what the cross-cloud join
    # draws the path to the cloud identity on. Declaring only service accounts left the
    # check with no row at all when RBAC was refused (review 2026-11-09, R-52).
    _def("K8S-WI-01", "K8S-KIEM", "LOW", None, _LEAST, _RBAC + ("serviceaccounts",),
         "kubectl get serviceaccount <SA> -n <NS> -o "
         "jsonpath='{.metadata.annotations}'",
         "A service account is annotated to federate with a cloud identity (Azure "
         "workload identity). A pod that runs as it can exchange its projected token for "
         "the cloud identity's credentials. So whatever that identity may do in the "
         "cloud can be done from inside the cluster. The annotation alone is only a "
         "hint. MonitorCloud confirms the trust from the cloud side and draws the path to "
         "the cloud identity once the tenant is connected. So this is a relationship to "
         "review, not a misconfiguration on its own.",
         "The pod can obtain the cloud identity's credentials and whatever they grant.",
         ("Confirm the federated credential on the cloud identity names this cluster's "
          "issuer and this exact service-account subject, and nothing wider.",
          "Limit the cloud identity to least privilege, and connect the tenant so "
          "MonitorCloud can trace the full path.")),
    # Node identity (engine/k8s_nodes): which cloud instance each node is, read from
    # spec.providerID by the shapes the cloud providers' own code builds. A relationship
    # to review, like K8S-WI-01: it reports INFO and WARN, never FAIL.
    _def("K8S-NI-01", "K8S-KIEM", "LOW", None, _LEAST, ("nodes",),
         "kubectl get nodes -o custom-columns=NAME:.metadata.name,ID:.spec.providerID",
         "A node that runs on a cloud instance carries that instance's cloud identity: an "
         "instance profile, a managed identity or a service account. The instance serves "
         "that identity's credentials from its metadata endpoint. So a pod that can reach "
         "the endpoint can act as the node does in the cloud, whatever service account "
         "the pod runs as. Whether a given pod can reach it is not read. It depends on "
         "the instance's metadata settings and on the network rules that apply to the "
         "pod. A pod with hostNetwork is on the node's own network. MonitorCloud reads "
         "which instance a node is from its spec.providerID, and joins the node to the "
         "instance when the cloud scope that holds it is connected. A node whose "
         "spec.providerID is missing, or is not a shape MonitorCloud has verified, is "
         "reported as not established, never as a node with no cloud identity. So this "
         "is a relationship to review, not a misconfiguration on its own.",
         "A pod that reaches its node's metadata endpoint can obtain the node's cloud "
         "credentials and whatever they grant.",
         ("Limit each node's cloud identity to what the kubelet needs, and give workloads "
          "their own identity through workload identity instead.",
          "Keep pods off the instance metadata endpoint, and remove hostNetwork: true "
          "from pod templates that do not need it.",
          "Connect the cloud scope that holds the instances so MonitorCloud can trace "
          "the full path.")),
    # AccuKnox parity P0.11: identities and grants nobody uses (engine/k8s_unused). The
    # API records no last use, so "unused" needs an audit log, and without one the rows
    # say "not established"; a binding to an account that does not exist is decided from
    # the API alone. CIS Kubernetes 2.0 section 5.1 has no recommendation on either, so
    # they carry the four frameworks alone.
    _def("K8S-KIEM-03", "K8S-KIEM", "LOW", None, _INACTIVE, ("serviceaccounts", "pods"),
         "kubectl delete serviceaccount <SA> -n <NS>",
         "A service account outside the system namespaces is not used. No pod runs as it, "
         f"and over at least {k8s_unused.UNUSED_DAYS} days of its life the API server's "
         "audit log shows no request made as it and no token issued for it. An identity "
         "nobody uses still authenticates. A long-lived token Secret created for it, or "
         "anyone who can create pods or tokens in its namespace, acts with whatever it is "
         "bound to. Nobody notices the use because nobody expects any. The Kubernetes "
         "API records no last use, so without an audit log this is reported as not "
         "established, never guessed.",
         "Standing grants nobody needs, held by an identity nobody watches.",
         ("Confirm nothing will run as it: kubectl get deploy,sts,ds,job,cronjob -n <NS> -o "
          "jsonpath='{..serviceAccountName}', and check operators and CI that may name it.",
          "See what it holds: kubectl get rolebindings,clusterrolebindings -A -o wide | grep "
          "<SA>, and kubectl get secrets -n <NS> --field-selector "
          "type=kubernetes.io/service-account-token for long-lived tokens created for it.",
          "Delete it and the bindings that name only it, then re-scan.")),
    _def("K8S-KIEM-04", "K8S-KIEM", "MEDIUM", None, _LEAST,
         _RBAC + ("serviceaccounts", "namespaces"),
         "kubectl delete clusterrolebinding <BINDING>",
         "A binding names a service account that does not exist, or the service accounts "
         "of a namespace that does not exist. It grants nothing today, so nobody reviews "
         "it. But RBAC matches a subject by name. So whoever next creates an account of "
         "that name (create serviceaccounts in the namespace is enough, or create "
         "namespaces when the namespace is gone) receives the binding's role as soon as "
         "the account exists. That is how a deleted workload's grant, often a broad one, "
         "passes to an unknown person. Users and groups are not judged. They have no API "
         "object, so their absence cannot be read.",
         "Whoever can create an account of that name receives the role the binding grants.",
         ("Confirm the account is permanently gone: kubectl get serviceaccount <SA> -n <NS>.",
          "Delete the binding (kubectl delete clusterrolebinding <BINDING>, or kubectl "
          "delete rolebinding <BINDING> -n <NS>), or remove the absent subject from it.",
          "Re-scan and confirm the binding no longer appears.")),
    _def("K8S-KIEM-05", "K8S-KIEM", "LOW", None, _INACTIVE, _RBAC,
         "kubectl delete clusterrolebinding <BINDING>",
         f"An operator's binding allowed no request in at least {k8s_unused.UNUSED_DAYS} "
         "days of the API server's audit log. The RBAC authorizer names the binding "
         "that allowed each request, and it never named this one. Every request the log "
         "records would have been allowed without it. So it is standing access that nobody "
         "uses: a former team member's, a removed tool's, or a forgotten break-glass grant. "
         "The Kubernetes "
         "API does not serve the audit log, so without one this is reported as not "
         "established, never guessed.",
         "A grant nobody uses, available to whoever obtains its subject's credentials.",
         ("Confirm it is not a break-glass or seasonal grant that is meant to stay unused.",
          "Delete it: kubectl delete clusterrolebinding <BINDING>, or kubectl delete "
          "rolebinding <BINDING> -n <NS>.",
          "Re-scan and confirm it no longer appears.")),
)}

#: The checks an audit log decides; a log that was configured and not read whole is a gap
#: on the coverage ledger for each.
_AUDIT_CHECKS = ("K8S-KIEM-03", "K8S-KIEM-05")

D.register(*DEFS.values())


# ── the scan ─────────────────────────────────────────────────────────────────
@dataclass
class K8sResult:
    """Shaped like the AWS scanner's ``Result``, so ``serialize_scanner`` projects it."""
    status: str
    check_id: str
    section: str
    resource: str
    message: str
    severity: str = ""
    compliance: Mapping = field(default_factory=dict)
    remediation_cmd: str = ""


_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass
class K8sScan:
    """A run cluster scan, in the shape ``hub/cnapp_service.serialize_scanner`` reads.
    ``account`` is the scope uid; ``region`` the distribution. No graph yet (the KIEM
    slice adds it)."""
    account: str
    region: str
    results: List[K8sResult]
    _coverage: aws_perm_ledger.CoverageManifest
    cluster: ClusterInfo
    collection: Collection
    graph: Optional[object] = None
    _perm_ledger: Optional[object] = None
    attack_paths: Tuple = ()
    choke_points: Tuple = ()
    #: what the scan says it could not cover (the identity graph's ranked paths, when
    #: their search was cut short); the hub stores it with the scan
    caveats: Tuple[str, ...] = ()
    #: audit-mode KubeArmor policies proposed against the proven paths
    #: (engine/k8s_kubearmor.py). MonitorCloud applies none of them.
    runtime_policies: Tuple[dict, ...] = ()

    @property
    def held_public(self) -> Optional[dict]:
        """The public addresses and host names of the cluster's LoadBalancer Services and
        Ingresses, for the outward view (engine/cnapp_outward). Read from
        status.loadBalancer.ingress[].ip and .hostname, the fields Kubernetes' OpenAPI model
        gives both kinds. Whole only when both lists were read."""
        if self.collection is None:
            return None
        gaps = [f"the {n} were not listed ({self.collection.not_evaluated[n]})"
                for n in ("services", "ingresses") if n in self.collection.not_evaluated]
        addresses, hosts = set(), set()
        for n in ("services", "ingresses"):
            for obj in self.collection.items.get(n) or ():
                lb = ((obj.get("status") or {}).get("loadBalancer") or {}) \
                    if isinstance(obj, dict) else {}
                for point in lb.get("ingress") or ():
                    if not isinstance(point, dict):
                        continue
                    try:
                        ip = ipaddress.ip_address(str(point.get("ip") or "").strip())
                        if ip.is_global:
                            addresses.add(str(ip))
                    except ValueError:
                        pass
                    h = str(point.get("hostname") or "").strip().rstrip(".").lower()
                    if h:
                        hosts.add(h)
        return {"provider": "kubernetes", "read": not gaps, "gaps": gaps,
                "addresses": sorted(addresses), "hosts": sorted(hosts), "ids": []}

    @property
    def cluster_inventory(self) -> Optional[dict]:
        """Namespaces, workloads and nodes, with the failing results per namespace and
        workload, for the Clusters screen (engine/k8s_inventory). Stored with the scan."""
        if self.collection is None or self.cluster is None:
            return None
        return k8s_inventory.inventory(self.collection, self.results, self.cluster.uid)

    def _build_finding_catalog(self) -> List[dict]:
        seen: Dict[str, dict] = {}
        for r in self.results:
            if r.status not in ("FAIL", "WARN"):
                continue
            e = seen.get(r.check_id)
            if e is None:
                d = _definition(r.check_id)
                e = seen[r.check_id] = {
                    "check_id": r.check_id, "section": r.section, "severity": r.severity,
                    "status": r.status, "compliance": dict(d.compliance),
                    "remediation_cmd": d.remediation, **d.as_detail(),
                    "affected": [], "count": 0, "distinct": 0}
            e["count"] += 1
            # A FAIL outranks a WARN, and the entry carries the check's WORST row. Taking
            # the first row's listed a CRITICAL failure as a LOW warning whenever a WARN
            # row came first (quality review 2026-11-20).
            if (r.status == "FAIL" and e["status"] != "FAIL") or (
                    r.status == e["status"]
                    and _SEV_ORDER.get(r.severity, 4) < _SEV_ORDER.get(e["severity"], 4)):
                e["status"], e["severity"] = r.status, r.severity
            if r.resource not in e["affected"]:
                e["distinct"] += 1
                if len(e["affected"]) < 25:
                    e["affected"].append(r.resource)
        evidence = cnapp_finding.evidence_by_check(self.results)
        for cid, e in seen.items():
            e["evidence"] = evidence.get(cid, [])
        return sorted(seen.values(),
                      key=lambda x: (_SEV_ORDER.get(x["severity"], 4), x["check_id"]))


def _definition(cid: str) -> D.CheckDef:
    """A check's definition: the API checks here, or the in-cluster runner's
    (``engine/k8s_runner_checks``), which read facts the API does not serve."""
    return DEFS[cid] if cid in DEFS else k8s_runner_checks.DEFS[cid]


def _result(status: str, cid: str, resource: str, message: str) -> K8sResult:
    d = _definition(cid)
    if status == "FAIL":
        return K8sResult(status, cid, d.section, resource, message, d.severity,
                         dict(d.compliance), d.remediation)
    if status == "WARN":
        return K8sResult(status, cid, d.section, resource, message, "LOW", dict(d.compliance))
    # A PASS row carries the check's controls too: a control is counted as passed
    # only from a row that names it, so without them no control of this provider
    # could ever pass (quality review 2026-11-20).
    return K8sResult(status, cid, d.section, resource, message, "",
                     dict(d.compliance) if status == "PASS" else {})


Row = Tuple[str, str, str]            # (status, resource, message)


class _Ctx:
    """The complete reads, with the cluster-wide pieces computed once."""

    def __init__(self, col: Collection, cluster: ClusterInfo):
        self.col, self.uid = col, cluster.uid
        self.cluster_id = f"k8s:{cluster.uid}:_:Cluster:{cluster.uid}"
        self._webhooks = None
        #: the API server's audit log (``k8s_unused.AuditActivity``), when one was read
        self.activity = None

    def get(self, name: str) -> List[dict]:
        return self.col.get(name) or []

    def obj_id(self, kind: str, meta: dict) -> str:
        return f"k8s:{self.uid}:{meta.get('namespace') or '_'}:{kind}:{meta.get('name', '?')}"

    def workload_pods(self) -> List[dict]:
        return [p for p in self.get("pods")
                if not C.is_system_namespace((p.get("metadata") or {}).get("namespace"))]

    def app_namespaces(self) -> List[dict]:
        return [n for n in self.get("namespaces")
                if not C.is_system_namespace((n.get("metadata") or {}).get("name"))]

    def webhooks(self) -> List[dict]:
        if self._webhooks is None:
            self._webhooks = C.enforcing_webhooks(self.get("validatingwebhookconfigurations"))
        return self._webhooks

    def rbac(self):
        return (self.get("clusterroles"), self.get("clusterrolebindings"), self.get("roles"),
                self.get("rolebindings"))


def _builtin(obj: dict) -> bool:
    """Created and reconciled by the API server itself: an operator cannot remove it."""
    labels = ((obj.get("metadata") or {}).get("labels")) or {}
    return labels.get("kubernetes.io/bootstrapping") == "rbac-defaults"


def _operator_bindings(bindings: List[dict], cluster_scope: bool) -> List[dict]:
    """The bindings without the grants Kubernetes itself ships. Read from the table of
    what Kubernetes ships (``k8s_rbac_defaults``), never from the bootstrap label: a
    subject added to a built-in binding, and a binding that only wears the label, are
    judged like any other (adversarial review 2026-11-22, K-1)."""
    return k8s_rbac_defaults.operator_grants(bindings, cluster_scope)


def _binding_kind(scope: str) -> str:
    return "ClusterRoleBinding" if scope == "cluster" else "RoleBinding"


def _binding_id(ctx: _Ctx, g: dict) -> str:
    ns = g["scope"].split(":", 1)[1] if g["scope"].startswith("namespace:") else None
    return ctx.obj_id(_binding_kind(g["scope"]), {"namespace": ns, "name": g["binding"]})


def _cluster_admins(ctx: _Ctx) -> Set[tuple]:
    crs, crbs, roles, rbs = ctx.rbac()
    ev = C.evaluate_rbac(crs, _operator_bindings(crbs, True), roles,
                         _operator_bindings(rbs, False))
    return set(ev["cluster_admin_subjects"])


def _rbac_anonymous(ctx: _Ctx) -> List[Row]:
    crs, crbs, roles, rbs = ctx.rbac()
    # Kubernetes binds three of its own roles to the all-authenticated and unauthenticated
    # groups itself (system:basic-user, system:discovery, system:public-info-viewer).
    # Those exact grants are left out; the same groups added to another built-in binding,
    # or a built-in name made again for another role, are not (K-1).
    ev = C.evaluate_rbac(crs, _operator_bindings(crbs, True), roles,
                         _operator_bindings(rbs, False))
    rows = []
    for a in ev["anonymous"]:
        rows.append(("FAIL", _binding_id(ctx, a),
                     f"{a['binding']} binds {a['role']} to {a['subject'].get('name')}"
                     + (" (an administrator role)" if a["admin"] else "")))
    return rows or [("PASS", ctx.cluster_id, "No binding grants a role to the anonymous "
                     "or all-authenticated groups")]


def _rbac_admin(ctx: _Ctx) -> List[Row]:
    crs, crbs, roles, rbs = ctx.rbac()
    # Every grant but the ones Kubernetes ships, whatever a binding's label says. A user
    # added to the built-in cluster-admin binding is an administrator an operator made
    # (adversarial review 2026-11-22, K-1), and so is `system:backdoor`: only the exact
    # subject Kubernetes puts on the exact binding is its own (K-4).
    ev = C.evaluate_rbac(crs, _operator_bindings(crbs, True), roles,
                         _operator_bindings(rbs, False))
    rows = []
    for a in ev["cluster_admin"]:
        rid = ctx.obj_id("ClusterRoleBinding", {"name": a["binding"]})
        said = (f"{a['binding']} gives {C.subject_label(a['subject'])} cluster-wide "
                f"administration ({a['role']})")
        if C.is_component_admin(a["subject"]):
            # A system namespace's service-account group: not a FAIL, and said (K-3).
            rows.append(("WARN", rid, _system_account_row(said)))
            continue
        rows.append(("FAIL", rid, said))
    return rows or [("PASS", ctx.cluster_id, "No operator-made binding gives a user, a "
                     "group or a service account cluster-wide administration")]


def _rbac_wildcard(ctx: _Ctx) -> List[Row]:
    rows = []
    for kind, objs in (("ClusterRole", ctx.get("clusterroles")), ("Role", ctx.get("roles"))):
        for r in objs:
            meta = r.get("metadata") or {}
            if _builtin(r) or str(meta.get("name", "")).startswith("system:") \
                    or r.get("aggregationRule"):
                continue
            if C._rules_wildcard(r.get("rules") or []):
                rows.append(("FAIL", ctx.obj_id(kind, meta),
                             f"{kind} {meta.get('name')} uses '*' in its rules"))
    return rows or [("PASS", ctx.cluster_id, "No operator-defined role uses a wildcard")]


#: Why a system namespace's service account that holds a grant is neither failed nor
#: passed (adversarial review 2026-11-22, K-3; the owner's decision of 2026-11-29).
_SYSTEM_ACCOUNT_WHY = (
    "This is not reported as a failure. A component installed into a system namespace "
    "(kube-system, kube-public, kube-node-lease) is expected to hold grants, and the scan "
    "cannot tell a component from a grant an operator made. Kubernetes itself does not "
    f"ship this grant ({k8s_rbac_defaults.COVERS}), so somebody installed it: confirm "
    "that the binding belongs to a component you run.")


def _system_account_row(grant: str) -> str:
    """The message of the WARN row for a grant an operator-made binding gives a system
    namespace's service account (or that namespace's service-account group).

    The grant used to pass in silence. It is marked NOT EVALUATED, the words every reader
    takes for "no verdict" (``cnapp_finding.not_established``), because that is what it
    is: the grant is read, but whether it is a component's or an operator's is not in the
    API. An unmarked WARN would count the check's controls as failed, which the decision
    rules out, and a PASS beside it would be the clean result it also rules out. A grant
    Kubernetes ships never reaches here (``k8s_rbac_defaults``)."""
    return cnapp_finding.not_established(
        f"whether this is a component's grant is not established: {grant}. "
        f"{_SYSTEM_ACCOUNT_WHY}")


def _granted(verbs: Set[str], targets: Tuple[Tuple[str, str], ...], what: str):
    """A check that some subject outside the system namespaces holds ``verbs`` on any of
    ``targets``; a system namespace's account that holds it is a WARN row (K-3)."""
    return _granted_any(((verbs, targets, what),), what)


def _granted_any(specs, what: str):
    """A check that some non-system subject holds any of several grants, each
    ``(verbs, targets, label)``: one row per subject and binding, naming every grant it
    holds through that binding."""
    def check(ctx: _Ctx) -> List[Row]:
        crs, crbs, roles, rbs = ctx.rbac()
        admins = _cluster_admins(ctx)
        found: Dict[tuple, Tuple[dict, List[str]]] = {}
        system: Dict[tuple, Tuple[dict, List[str]]] = {}
        for verbs, targets, label in specs:
            for group, resource in targets:
                for g in C.subjects_granted(crs, _operator_bindings(crbs, True), roles,
                                            _operator_bindings(rbs, False), verbs, group,
                                            resource):
                    s = g["subject"]
                    if C._subject_key(s) in admins:
                        continue            # admins are K8S-RBAC-02's
                    # A system namespace's service account is not failed, and not passed
                    # in silence either: its grant is a row of its own (K-3).
                    held = system if C.is_system_account(s) else found
                    key = (C._subject_key(s), g["binding"], g["scope"])
                    labels = held.setdefault(key, (g, []))[1]
                    if label not in labels:
                        labels.append(label)

        def said(g, labels):
            return (f"{C.subject_label(g['subject'])} can {' and '.join(labels)} through "
                    f"{g['binding']} ({g['role']}, {g['scope']})")
        rows = [("FAIL", _binding_id(ctx, g), said(g, labels))
                for g, labels in found.values()]
        rows += [("WARN", _binding_id(ctx, g), _system_account_row(said(g, labels)))
                 for g, labels in system.values()]
        return rows or [("PASS", ctx.cluster_id, f"No operator-granted subject can {what}")]
    return check


def _pods_with(key: str, label: str):
    def check(ctx: _Ctx) -> List[Row]:
        pods = ctx.workload_pods()
        if not pods:
            return [("INFO", ctx.cluster_id, "No pods outside the system namespaces")]
        rows = []
        for p in pods:
            hit = C.pod_primitives(p)[key]
            if hit:
                where = ", ".join(hit) if isinstance(hit, list) else "the pod"
                rows.append(("FAIL", ctx.obj_id("Pod", p.get("metadata") or {}),
                             f"{label}: {where}"))
        return rows or [("PASS", ctx.cluster_id,
                         f"No pod outside the system namespaces is flagged for: {label}")]
    return check


def _sa_default_automount(ctx: _Ctx) -> List[Row]:
    rows = []
    for sa in ctx.get("serviceaccounts"):
        meta = sa.get("metadata") or {}
        if meta.get("name") != "default" or C.is_system_namespace(meta.get("namespace")):
            continue
        if C.sa_automounts_token(sa):
            rows.append(("FAIL", ctx.obj_id("ServiceAccount", meta),
                         f"The default service account in {meta.get('namespace')} mounts "
                         f"its token into every pod that uses it"))
        else:
            rows.append(("PASS", ctx.obj_id("ServiceAccount", meta),
                         f"The default service account in {meta.get('namespace')} does not "
                         f"automount its token"))
    return rows or [("INFO", ctx.cluster_id, "No default service account outside the "
                     "system namespaces")]


def _sa_default_used(ctx: _Ctx) -> List[Row]:
    pods = ctx.workload_pods()
    if not pods:
        return [("INFO", ctx.cluster_id, "No pods outside the system namespaces")]
    rows = [("FAIL", ctx.obj_id("Pod", p.get("metadata") or {}),
             "The pod runs as the default service account")
            for p in pods if C.pod_service_account(p) == "default"]
    return rows or [("PASS", ctx.cluster_id, "Every pod runs as its own service account")]


def _admission_cluster(ctx: _Ctx) -> List[Row]:
    nss = ctx.app_namespaces()
    if not nss:
        return [("INFO", ctx.cluster_id, "No namespaces outside the system ones")]
    states = [C.namespace_policy(n, ctx.webhooks()) for n in nss]
    enforced = [why for state, why in states if state == "enforced"]
    if enforced:
        return [("PASS", ctx.cluster_id, f"Pod admission is controlled ({enforced[0]}; "
                 f"{len(enforced)} of {len(nss)} namespaces)")]
    return [("WARN", ctx.cluster_id, "No pod admission control is visible: no namespace "
             "enforces Pod Security and no fail-closed webhook validates pods. A "
             "cluster-wide Pod Security default would not be visible through the API")]


def _admission_namespace(ctx: _Ctx) -> List[Row]:
    nss = ctx.app_namespaces()
    if not nss:
        return [("INFO", ctx.cluster_id, "No namespaces outside the system ones")]
    rows = []
    for n in nss:
        meta = n.get("metadata") or {}
        state, why = C.namespace_policy(n, ctx.webhooks())
        status = {"enforced": "PASS", "privileged": "FAIL"}.get(state, "WARN")
        rows.append((status, ctx.obj_id("Namespace", {"name": meta.get("name")}), why))
    return rows


def _network(default_deny: bool):
    def check(ctx: _Ctx) -> List[Row]:
        nss = ctx.app_namespaces()
        if not nss:
            return [("INFO", ctx.cluster_id, "No namespaces outside the system ones")]
        nps = ctx.get("networkpolicies")
        rows = []
        for n in nss:
            name = (n.get("metadata") or {}).get("name")
            ok = (C.namespace_has_default_deny(nps, name) if default_deny
                  else C.namespace_has_network_policy(nps, name))
            what = "a default-deny NetworkPolicy" if default_deny else "a NetworkPolicy"
            rows.append(("PASS" if ok else "FAIL", ctx.obj_id("Namespace", {"name": name}),
                         f"{'Has' if ok else 'No'} {what}"))
        return rows
    return check


def _secret_env(ctx: _Ctx) -> List[Row]:
    pods = ctx.workload_pods()
    if not pods:
        return [("INFO", ctx.cluster_id, "No pods outside the system namespaces")]
    rows = []
    for p in pods:
        refs = C.secret_env_refs(p)
        if refs:
            rows.append(("FAIL", ctx.obj_id("Pod", p.get("metadata") or {}),
                         f"Secrets taken as environment variables: {', '.join(refs)}"))
    return rows or [("PASS", ctx.cluster_id, "No pod takes a Secret as environment variables")]


def _default_namespace(ctx: _Ctx) -> List[Row]:
    pods = ctx.get("pods")
    rows = [("FAIL", ctx.obj_id("Pod", p.get("metadata") or {}),
             "The pod runs in the default namespace")
            for p in pods if (p.get("metadata") or {}).get("namespace") == "default"]
    return rows or [("PASS", ctx.cluster_id, "No pod runs in the default namespace")]


def _container_check(test, label: str, passed: str):
    """FAIL per pod outside the system namespaces naming the containers ``test`` holds
    for; INFO when there are no such pods."""
    def check(ctx: _Ctx) -> List[Row]:
        pods = ctx.workload_pods()
        if not pods:
            return [("INFO", ctx.cluster_id, "No pods outside the system namespaces")]
        rows = []
        for p in pods:
            bad = [str(c.get("name") or "?")
                   for c in ((p.get("spec") or {}).get("containers") or ())
                   if isinstance(c, dict) and test(c)]
            if bad:
                rows.append(("FAIL", ctx.obj_id("Pod", p.get("metadata") or {}),
                             f"{label}: {', '.join(bad)}"))
        return rows or [("PASS", ctx.cluster_id, passed)]
    return check


def mutable_image(image: str) -> bool:
    """True for an image named by the :latest tag or by no tag (which Kubernetes reads as
    :latest); False for a digest or any other tag, and for an empty name."""
    img = str(image or "").strip()
    if not img or "@" in img:
        return False
    last = img.rsplit("/", 1)[-1]
    return ":" not in last or last.rsplit(":", 1)[1] == "latest"


def _limits(c: dict) -> dict:
    lim = (c.get("resources") or {}).get("limits")
    return lim if isinstance(lim, dict) else {}


def _naked_pods(ctx: _Ctx) -> List[Row]:
    pods = ctx.workload_pods()
    if not pods:
        return [("INFO", ctx.cluster_id, "No pods outside the system namespaces")]
    rows = [("FAIL", ctx.obj_id("Pod", p.get("metadata") or {}),
             "The pod names no owner: no controller recreates or updates it")
            for p in pods if not ((p.get("metadata") or {}).get("ownerReferences"))]
    return rows or [("PASS", ctx.cluster_id, "Every pod outside the system namespaces has "
                                             "a controller")]



_ESCALATION_RESOURCES = (("rbac.authorization.k8s.io", "clusterroles"),
                         ("rbac.authorization.k8s.io", "roles"))
_IMPERSONATE = (("", "users"), ("", "groups"), ("", "serviceaccounts"))


def _privesc(ctx: _Ctx) -> List[Row]:
    rows = _granted({"bind", "escalate"}, _ESCALATION_RESOURCES,
                    "bind or escalate roles")(ctx)
    rows += _granted({"impersonate"}, _IMPERSONATE, "impersonate others")(ctx)
    flagged = [r for r in rows if r[0] in ("FAIL", "WARN")]
    return flagged or [("PASS", ctx.cluster_id, "No operator-granted subject can bind, "
                        "escalate or impersonate")]


_ANY = {"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}
_WRITE = {"create", "update", "patch", "delete", "deletecollection"}

#: check id -> its evaluation over the complete reads.
def _scc(cid: str):
    def check(ctx: _Ctx) -> List[Row]:
        crs, crbs, roles, rbs = ctx.rbac()
        return k8s_adapters.scc_rows(
            cid, ctx.get("securitycontextconstraints"), crs, crbs, roles, rbs,
            obj_id=ctx.obj_id, cluster_id=ctx.cluster_id)
    return check


CHECKS: Dict[str, Callable[[_Ctx], List[Row]]] = {
    "K8S-OCP-01": _scc("K8S-OCP-01"), "K8S-OCP-02": _scc("K8S-OCP-02"),
    "K8S-OCP-03": _scc("K8S-OCP-03"),
    "K8S-RBAC-01": _rbac_anonymous,
    "K8S-RBAC-02": _rbac_admin,
    "K8S-RBAC-03": _granted({"get", "list", "watch"}, (("", "secrets"),), "read Secrets"),
    "K8S-RBAC-04": _rbac_wildcard,
    # Review 2026-11-09, R-20: a workload controller creates the pod its writer chose, and
    # an update swaps a running pod's image; both are "create pods" by another name.
    "K8S-RBAC-05": _granted_any(
        (({"create"}, (("", "pods"),), "create pods"),
         ({"create", "update", "patch"}, k8s_kiem.WORKLOAD_CONTROLLERS,
          "create or change workload controllers"),
         ({"update", "patch"}, (("", "pods"),), "change running pods")),
        "create pods, directly or through a workload controller"),
    "K8S-RBAC-06": _privesc,
    "K8S-RBAC-07": _granted({"create"}, (("", "persistentvolumes"),),
                            "create PersistentVolumes"),
    "K8S-RBAC-08": _granted(_ANY, (("", "nodes/proxy"),), "use nodes/proxy"),
    "K8S-RBAC-09": _granted({"update", "patch"},
                            (("certificates.k8s.io", "certificatesigningrequests/approval"),),
                            "approve certificate requests"),
    "K8S-RBAC-10": _granted(_WRITE, (("admissionregistration.k8s.io",
                                      "validatingwebhookconfigurations"),
                                     ("admissionregistration.k8s.io",
                                      "mutatingwebhookconfigurations")),
                            "change admission webhooks"),
    "K8S-RBAC-11": _granted({"create"}, (("", "serviceaccounts/token"),),
                            "create service account tokens"),
    "K8S-SA-01": _sa_default_automount,
    "K8S-SA-02": _sa_default_used,
    "K8S-POD-01": _pods_with("privileged", "privileged containers"),
    "K8S-POD-02": _pods_with("host_pid", "shares the node's process namespace"),
    "K8S-POD-03": _pods_with("host_ipc", "shares the node's IPC namespace"),
    "K8S-POD-04": _pods_with("host_network", "uses the node's network"),
    "K8S-POD-05": _pods_with("privilege_escalation", "containers that allow privilege "
                             "escalation"),
    "K8S-POD-06": _pods_with("root", "containers that may run as root"),
    "K8S-POD-07": _pods_with("net_raw", "containers that keep NET_RAW"),
    "K8S-POD-08": _pods_with("capabilities", "added capabilities"),
    "K8S-POD-09": _pods_with("host_process", "Windows HostProcess containers"),
    "K8S-POD-10": _pods_with("host_path", "hostPath volumes"),
    "K8S-POD-11": _pods_with("host_port", "containers with a hostPort"),
    "K8S-POD-12": _pods_with("seccomp", "containers with no seccomp profile"),
    "K8S-ADM-01": _admission_cluster,
    "K8S-PSA-01": _admission_namespace,
    "K8S-NET-01": _network(default_deny=False),
    "K8S-NET-02": _network(default_deny=True),
    "K8S-SEC-01": _secret_env,
    "K8S-NS-01": _default_namespace,
    "K8S-WL-01": _container_check(lambda c: not c.get("readinessProbe"),
                                  "containers with no readiness probe",
                                  "Every container outside the system namespaces has a "
                                  "readiness probe"),
    "K8S-WL-02": _container_check(lambda c: not c.get("livenessProbe"),
                                  "containers with no liveness probe",
                                  "Every container outside the system namespaces has a "
                                  "liveness probe"),
    "K8S-WL-03": _container_check(lambda c: mutable_image(c.get("image")),
                                  "containers whose image is :latest or untagged",
                                  "No container outside the system namespaces runs an "
                                  "image by :latest or with no tag"),
    "K8S-WL-04": _container_check(
        lambda c: (c.get("securityContext") or {}).get("readOnlyRootFilesystem") is not True,
        "containers with a writable root filesystem",
        "Every container outside the system namespaces has a read-only root filesystem"),
    "K8S-WL-05": _container_check(lambda c: _limits(c).get("cpu") in (None, ""),
                                  "containers with no CPU limit",
                                  "Every container outside the system namespaces has a "
                                  "CPU limit"),
    "K8S-WL-06": _container_check(lambda c: _limits(c).get("memory") in (None, ""),
                                  "containers with no memory limit",
                                  "Every container outside the system namespaces has a "
                                  "memory limit"),
    "K8S-WL-07": _naked_pods,
    # KIEM (slice 3): read from the identity analysis computed once per scan (ctx.kiem).
    "K8S-KIEM-01": lambda ctx: ctx.kiem.rows["subject"],
    "K8S-KIEM-02": lambda ctx: ctx.kiem.rows["pod"],
    "K8S-WI-01": lambda ctx: ctx.kiem.rows["wi"],
    # which cloud instance each node is; the graph's KubeNode nodes carry the same facts
    "K8S-NI-01": lambda ctx: k8s_nodes.rows(ctx.get("nodes"), ctx.cluster_id),
    # P0.11: use is proven by a pod or the audit log, never assumed from silence.
    "K8S-KIEM-03": lambda ctx: k8s_unused.unused_service_accounts(ctx.col, ctx.uid,
                                                                  ctx.activity),
    "K8S-KIEM-04": lambda ctx: k8s_unused.dangling_bindings(ctx.col, ctx.uid),
    "K8S-KIEM-05": lambda ctx: k8s_unused.unused_bindings(ctx.col, ctx.uid, ctx.activity),
}


def evaluate(col: Collection, cluster: ClusterInfo, *, issuer=None,
             activity=None, runner=None, vuln_bundle=None, image_vulns=None) -> K8sScan:
    """Every check over ``col``. A check whose reads did not all complete is NOT
    EVALUATED, and the coverage ledger names the refused grant where there was one.
    ``issuer`` is the cluster's OpenID issuer (``k8s_source.read_issuer``, or the issuer
    string), carried onto the KIEM graph so the workload-identity join can match it. An
    issuer read that was refused, throttled or failed is a gap on the ledger: the join
    can then only condition the paths it draws (review 2026-11-09, R-26).

    ``activity`` is the cluster's API-server audit log as a ``k8s_unused.AuditActivity``,
    the only evidence that an identity no pod names is unused. None (no log was read)
    leaves those rows "not established" and the ledger untouched, as an issuer the caller
    did not read does; a log that was configured and not read whole is a gap on it.

    ``runner`` is what the in-cluster runner pushed (``k8s_runner.RunnerFacts``; the
    plugin always passes one, ``k8s_runner.UNREAD`` when nothing was pushed), and its
    checks (``engine/k8s_runner_checks``) join the scan: node CIS, node and running-image
    CVEs against ``vuln_bundle``, in-cluster TLS posture and AI inference servers. Unread
    (or a part switched off), those checks do not run, the scan carries a caveat naming
    them and the ledger is untouched, as with no audit feed; once a runner reports, what it
    should have seen and did not is a gap on the ledger. None (a caller that does not hold
    runner facts at all) leaves those checks out without a caveat."""
    from engine.k8s_source import ISSUER_PATH, as_issuer, cluster_scope_uid
    ctx = _Ctx(col, cluster)
    ctx.activity = activity
    iss = as_issuer(issuer)
    # the running images' CVEs, from the runner's reads and the hub's registry scans
    # (``image_vulns``, by digest), drawn under the pods on the KIEM graph
    from engine import k8s_image_vulns
    vulns = k8s_image_vulns.merge(
        k8s_image_vulns.from_runner(runner, col.get("pods"), vuln_bundle), image_vulns or {})
    ctx.kiem = k8s_kiem.analyze(col, cluster, iss, image_vulns=vulns)
    cov = aws_perm_ledger.CoverageManifest(
        enumerated=sorted(col.items),
        not_enumerable={n: col.denied.get(n, why) for n, why in sorted(col.not_evaluated.items())})
    if iss is not None and iss.unread:
        if iss.denied:
            cov.note_denied("K8S-WI-01", iss.denied, scope="the cluster's OpenID issuer")
        else:
            cov.not_evaluated["K8S-WI-01"] = (
                f"GET {ISSUER_PATH} {iss.reason}: the cluster's OpenID issuer, which the "
                f"workload-identity join matches a cloud trust on, NOT established")
    gap = k8s_unused.ledger_gap(activity, cluster.uid)
    if gap is not None:
        why, refused = gap
        for cid in _AUDIT_CHECKS:
            if refused:
                cov.note_denied(cid, refused, scope="the API-server audit log")
            else:
                cov.not_evaluated[cid] = why
    results: List[K8sResult] = []
    for cid, check in CHECKS.items():
        if cid in DISTRO_ONLY and cluster.distro != DISTRO_ONLY[cid] \
                and not getattr(cluster, "groups_read", True):
            # The API group list was never read, so "this is not an OpenShift cluster"
            # was never heard. That is a gap, not "not applicable" (quality review
            # 2026-11-20).
            why = (f"the API group list (GET /apis) could not be read, so whether this "
                   f"is a {DISTRO_ONLY[cid]} cluster is not established")
            cov.not_evaluated[cid] = why
            results.append(_result("INFO", cid, ctx.cluster_id, f"NOT EVALUATED — {why}"))
            continue
        if cid in DISTRO_ONLY and cluster.distro != DISTRO_ONLY[cid]:
            # Another distribution's check: refused, and said. It is not a gap in this
            # scan's coverage, because there is nothing here for it to read.
            results.append(_result(
                "INFO", cid, ctx.cluster_id,
                f"NOT APPLICABLE: this check runs on {DISTRO_ONLY[cid]} clusters, and "
                f"nothing the API server said identifies this one as {DISTRO_ONLY[cid]} "
                f"(distribution: {cluster.distro})"))
            continue
        gaps = [n for n in READS[cid] if col.get(n) is None]
        if gaps:
            why = "; ".join(col.explain(n) if n in col.not_evaluated else f"{n} was not read"
                            for n in gaps)
            denied = [col.denied[n] for n in gaps if n in col.denied]
            for action in denied:
                cov.note_denied(cid, action)
            if not denied:
                cov.not_evaluated[cid] = why
            results.append(_result("INFO", cid, ctx.cluster_id, f"NOT EVALUATED — {why}"))
            continue
        if "clusterroles" in READS[cid] and not ctx.get("clusterroles"):
            # Every API server serves its built-in ClusterRoles, so an empty list is not a
            # cluster with no grants: it is a read that saw nothing, and never a PASS.
            results.append(_result("INFO", cid, ctx.cluster_id, "No ClusterRoles were "
                                   "returned, which no working API server does"))
            continue
        results += [_result(status, cid, resource, message)
                    for status, resource, message in check(ctx)]
    caveats = list(ctx.kiem.caveats)
    # Rancher is not a distribution: it is who else administers the cluster. Said on
    # positive evidence only (its agent's pod), and never scored.
    agent = k8s_adapters.rancher_agent(col.get("pods"))
    if agent:
        caveats.append(
            f"This cluster runs Rancher's cluster agent ({k8s_adapters.RANCHER_NAMESPACE}/"
            f"{agent}): the Rancher server that manages it administers it too, and who "
            f"holds access there is outside this scan.")
    if runner is not None:
        rows, gaps, notes = k8s_runner_checks.evaluate(col, cluster, runner,
                                                       vuln_bundle=vuln_bundle)
        results += [_result(status, cid, resource, message)
                    for status, cid, resource, message in rows]
        for cid, why in sorted(gaps.items()):
            cov.not_evaluated[cid] = why
        caveats += notes
    return K8sScan(account=cluster_scope_uid(cluster.uid), region=cluster.distro,
                   results=results, _coverage=cov, cluster=cluster, collection=col,
                   graph=ctx.kiem.graph, attack_paths=tuple(ctx.kiem.paths),
                   choke_points=tuple(ctx.kiem.chokes), caveats=tuple(caveats),
                   runtime_policies=tuple(k8s_kubearmor.propose(
                       ctx.kiem.graph, ctx.kiem.paths, col.get("pods") or [])))
