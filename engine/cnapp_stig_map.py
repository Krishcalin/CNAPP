#!/usr/bin/env python3
"""cnapp_stig_map.py — the DISA Security Technical Implementation Guides MonitorCloud was asked
about, mapped as DATA (P0.9 of docs/ACCUKNOX_PARITY_PLAN.md).

Four STIGs, every rule in each, what kind of state the rule's own check text reads, and
what MonitorCloud does about it. ``scripts/stig_benchmark.py`` renders this into
``docs/DISA_STIG.md`` (GENERATED; never hand-edit it) and ``tests/test_stig_map.py`` holds
the mapping, the checks that cite it and the framework registry together.

WHICH STIGS, AND WHY THESE. Read from DISA's own download host (dl.dod.cyber.mil), the
XCCDF ``Benchmark`` of each zip parsed on 2026-11-10:

* **Kubernetes STIG, Version 2 Release 6** (``Kubernetes_STIG``, benchmark date 01 Apr
  2026, 92 rules). V2R7 is not published.
* **Red Hat Enterprise Linux 9 STIG, V2R10** (benchmark date 30 Sep 2026, 445 rules).
* **Red Hat Enterprise Linux 8 STIG, V2R9** (benchmark date 30 Sep 2026, 371 rules).
* **Amazon Linux 2023 STIG, V1R5** (benchmark date 30 Sep 2026, 187 rules).

THERE IS NO "AWS STIG", AND THIS FILE DOES NOT INVENT ONE. DISA covers commercial cloud with
the Cloud Computing Mission Owner SRGs (a Network SRG and an Operating System SRG), which
are Security Requirements Guides: product-neutral requirements, not rules stated against
an AWS service API. Nothing in them is a setting an AWS read returns, so there is nothing
for a control-plane check to cite. The one DISA STIG that names AWS is the Amazon Linux
2023 STIG, which is an operating-system STIG and sits beside the two RHEL ones below.
``AWS_STATEMENT`` says this in the words the generated document uses.

WHAT IS DECIDED, AND WHY SO LITTLE. A STIG rule is decided here only where an existing
check genuinely decides it from configuration (the CIS discipline: never cite a number a
check cannot fail on).

* Kubernetes: three rules, each NARROWED — a check whose FAIL is a STIG finding but whose
  PASS does not establish the whole rule, and the ``REASONS`` entry says what is left out.
  77 more read control-plane manifests or node files that the Kubernetes API does not
  show; on a managed control plane (EKS, AKS, GKE) the control-plane half is not
  readable by the customer at all.
* The three operating-system STIGs: NONE. Their rules read in-guest state. The package
  rules are a GAP, not a decision: SSM Inventory reports installed packages, but the
  checks that read it (AL2-01/02, CIS Amazon Linux 2) apply AL2's lists to every Linux
  host and never ask which distribution a host runs, so citing a RHEL rule on them would
  fail the RHEL STIG because of an Amazon Linux 2 host. That is the "weak fit" in so many
  words. Everything that reads a file, a mode, an account database or the running kernel
  is BLOCKED on the same capabilities the CIS Amazon Linux 2 mapping names
  (``aws_cis_al2_map.BLOCKERS``) — chiefly ``aws_sidescan_fs.DissectExtractor``.

WHICH ARE REGISTERED AS FRAMEWORKS. Only the Kubernetes STIG (``DISA-STIG-K8S``), because
it is the only one a check cites. Registering the operating-system STIGs would list three
frameworks in ``GET /compliance/frameworks`` that MonitorCloud evaluates none of, which reads
to every consumer as coverage.

THE CITATION IS THE V-ID (the STIG "Group ID"). It is stable across releases, which the
SV- rule id (it carries a revision suffix) and the STIG id are not guaranteed to be, and it
is what STIG Viewer and eMASS key on. ``framework_citation`` renders it as
``DISA Kubernetes STIG V2R6/V-242383``.

ON THE SOURCE DOCUMENTS. DISA publishes the STIGs for public download (public.cyber.mil;
"other agencies and organizations are free to use it", in each Overview), and the
Kubernetes and RHEL 8 Overviews say "Developed by DISA for the DoD" — work of a US federal
agency, which 17 U.S.C. 105 leaves without US copyright. DISA does not state a licence in
terms, and two of the four are co-developed with a vendor (RHEL 9 "by Red Hat and DISA",
Amazon Linux 2023 "by Amazon and DISA"). So this file carries rule IDENTIFIERS, severities
and this project's own classification of each check, plus — for the Kubernetes STIG alone,
a DISA work — DISA's one-line rule titles as identifiers. No discussion, check or fix text
is reproduced, and package names are carried as facts about the operating system.

Pure: no I/O. Imports nothing from the check modules, which cite it.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

__all__ = [
    "FRAMEWORK_K8S", "SOURCES", "VERDICTS", "OWNING", "REASONS", "BLOCKERS",
    "Stig", "STIGS", "AWS_STATEMENT", "by_key", "homes", "counts", "cited_by",
]

FRAMEWORK_K8S = "DISA-STIG-K8S"

# ─── what kind of state a rule's check text reads ─────────────────────────────────
#: Kubernetes API objects, read through engine/k8s_source.
API = "API"
#: control-plane manifests, flags and files (API server, controller manager, scheduler,
#: etcd) — on the control-plane node, and on a managed control plane not readable at all.
CONTROL_PLANE = "CONTROL_PLANE"
#: kubelet configuration and flags, node files and node services.
NODE = "NODE"
#: an organisational record — a registration, an approval, a documented requirement.
RECORD = "RECORD"
#: installed packages (operating-system STIGs).
PKG = "PKG"
#: systemd unit state.
SERVICE = "SERVICE"
#: the running kernel and live system state (sysctl, modules, mounts, firewall, SELinux).
KERNEL = "KERNEL"
#: file content.
FILE = "FILE"
#: file permissions and ownership.
FILEMODE = "FILEMODE"
#: the account databases.
ACCOUNT = "ACCOUNT"
#: could not be classified from the check text by the rules this project used; named
#: rather than folded into FILE so the number is visible.
OTHER = "OTHER"
#: the operating-system release itself (is it vendor-supported).
PLATFORM = "PLATFORM"
#: the host's patch state.
PATCH = "PATCH"

SOURCES = (API, CONTROL_PLANE, NODE, RECORD, PKG, SERVICE, KERNEL, FILE, FILEMODE, ACCOUNT,
           OTHER, PLATFORM, PATCH)

# ─── verdicts ─────────────────────────────────────────────────────────────────────
#: a check decides the rule exactly and can FAIL on it.
COVERED = "covered"
#: a check's FAIL is a finding under the rule, but its PASS does not establish the whole
#: rule; ``REASONS[detail]`` says what is left out.
NARROWED = "narrowed"
#: decidable from a read MonitorCloud already makes, and no check decides it yet. A backlog
#: item somebody could build, not a capability that does not exist.
GAP = "gap"
#: the state the rule reads is not visible to MonitorCloud; ``REASONS[detail]`` names the
#: capability that would make it so.
BLOCKED = "blocked"
#: settled by a human judgement or an organisational record, not by any read.
PROCESS = "process"
#: the STIG's own check text scopes the rule to releases MonitorCloud does not meet.
NOT_APPLICABLE = "not_applicable"

VERDICTS = (COVERED, NARROWED, GAP, BLOCKED, PROCESS, NOT_APPLICABLE)
OWNING = (COVERED, NARROWED)

#: (STIG id, severity, source, verdict, checks, detail). ``detail`` keys ``REASONS``.
Rule = Tuple[str, str, str, str, Tuple[str, ...], str]

#: capability -> what it is and what would lift it. The three operating-system blockers
#: carry the CIS Amazon Linux 2 mapping's names (``aws_cis_al2_map.BLOCKERS``), because they
#: are the same missing capabilities; tests/test_stig_map.py holds the names together.
BLOCKERS: Dict[str, str] = {
    "K8S_CONTROL_PLANE": (
        "reading the control plane's own configuration: the static-pod manifests under "
        "/etc/kubernetes/manifests, the flags the API server, controller manager, scheduler "
        "and etcd run with, and the PKI and kubeconfig files beside them. The Kubernetes API "
        "does not report any of it. On a self-managed control plane the in-cluster runner "
        "(plan P2.4) could read it from the node; on EKS, AKS and GKE the provider runs the "
        "control plane and the customer cannot read these files at all, so the rule is the "
        "provider's to meet and is answered by the provider's own attestation"),
    "K8S_NODE": (
        "reading a node: the kubelet's flags and configuration file, file modes and owners "
        "under /etc/kubernetes and /var/lib/kubelet, systemd units such as sshd, and binaries "
        "installed on the host. The in-cluster runner (plan P2.4) or the host side-scan "
        "(plan P2.1/P2.2) would read these; the Kubernetes API does not"),
    "FILESYSTEM": (
        "reading a file, a file mode or an account database inside the instance. The seam "
        "exists (aws_sidescan.FilesystemExtractor over the EBS-snapshot block plane), but its "
        "production implementation, aws_sidescan_fs.DissectExtractor, raises "
        "SideScanUnavailable on purpose rather than return a guessed inventory that could "
        "false-clean a host. It is the capability the CIS Amazon Linux 2 mapping waits on, "
        "and plan P2.1 builds it"),
    "RUNTIME": (
        "reading the RUNNING system: a live sysctl value, loaded kernel modules, active "
        "mounts, the firewall's or SELinux's current state, or the audit rules in force. A "
        "disk image shows what is configured, not what is in effect, and there is no "
        "read-only path to the live state: ssm:SendCommand would answer it and executes "
        "code, which is outside this product's charter. Some of these become decidable on "
        "the weaker claim of the next-boot configuration once FILESYSTEM is lifted"),
    "SERVICE_INVENTORY": (
        "SSM Inventory reporting systemd unit state. AWS:Service is collected for Windows "
        "services; whether a Linux instance reports anything under it is not something this "
        "mapping asserts (aws_cis_al2 reads what is there and says when it is absent)"),
}

#: every non-blocker ``detail`` a row may carry, and what it means.
REASONS: Dict[str, str] = dict(BLOCKERS, **{
    "DEFAULT_NS_PODS_ONLY": (
        "K8S-NS-01 fails every pod in the default namespace, and a pod there is exactly what "
        "the rule's `kubectl get all` would return, so its FAIL is a finding. The rule also "
        "covers kube-public and kube-node-lease and every object kind `get all` lists "
        "(services other than `kubernetes`, deployments, replica sets, jobs), which the "
        "check does not read, so its PASS does not establish the rule"),
    "WORKLOAD_PODS_ONLY": (
        "K8S-SEC-01 fails a pod that takes a Secret through env[].valueFrom.secretKeyRef or "
        "envFrom[].secretRef, which is the rule's finding. It reads the running pods outside "
        "the kube-* namespaces; the rule also asks for the system namespaces and for "
        "workload templates (a Deployment scaled to zero has no pod), so its PASS does not "
        "establish the rule"),
    "RBAC_HALF_ONLY": (
        "K8S-RBAC-03 fails a non-system subject that can get, list or watch Secrets, and "
        "K8S-RBAC-02 one holding cluster-admin, which includes that read: each is the rule's "
        "finding unless a documented organisational requirement covers the grant, which "
        "MonitorCloud records as an approver-bound waiver. The rule's second clause (Secrets "
        "attached to workloads without a documented requirement) is not judged"),
    "DASHBOARD": (
        "the rule lists pods labelled k8s-app=kubernetes-dashboard, which the pods read "
        "already returns; no check looks for the label yet"),
    "HOSTPORT_BELOW_1024": (
        "the rule fails a user pod binding a host port below 1024. K8S-POD-11 reads the same "
        "field but fails EVERY hostPort, so it would fail a compliant pod on port 8080 and "
        "is deliberately not cited; a check judging the 1024 threshold is not built"),
    "IMAGE_VERSIONS": (
        "the rule fails a cluster running more than one version of the same image, which "
        "the pods read shows; no check compares image tags across pods yet"),
    "PPSM": (
        "the rule compares the component's ports and protocols with the DoD Ports, "
        "Protocols, and Services Management Category Assurance List, a registration "
        "outside the cluster; the manifests it reads are control-plane files besides"),
    "USER_POD_JUDGEMENT": (
        "whether a pod in kube-system, kube-public or kube-node-lease is a 'user pod' is a "
        "judgement about which components the distribution ships, not a field any object "
        "carries"),
    "SENSITIVE_CONTENT_REVIEW": (
        "the rule is a manual review of every object and ConfigMap for sensitive values; "
        "MonitorCloud does not read ConfigMap contents"),
    "PRE_1_26": (
        "the STIG's own check text: 'only applicable for Kubernetes versions 1.25 and older'. "
        "DynamicKubeletConfig was removed in Kubernetes 1.26"),
    "PRE_1_25": (
        "the STIG's check text gives only a 'Pre-version 1.25 Check'. PodSecurityPolicy was "
        "removed in Kubernetes 1.25, and the Pod Security Admission rules that replace it "
        "(V-254800, V-254801) read control-plane files"),
    "PACKAGE": (
        "SSM Inventory (AWS:Application) reports the packages and DescribeInstanceInformation "
        "reports the distribution, so the rule is decidable from reads MonitorCloud already "
        "makes. No check is scoped to the distribution: AL2-01/02 apply the CIS Amazon Linux "
        "2 lists to every Linux host, and citing this rule on them would fail it because of "
        "a host the STIG does not govern"),
    "PLATFORM": (
        "DescribeInstanceInformation reports PlatformName and PlatformVersion; judging "
        "'vendor-supported' needs the vendor's lifecycle table beside it, which no check "
        "holds for these distributions yet"),
    "PATCH": (
        "SSM Patch Manager reports each instance's patch state, and SSM-02 reads it — for "
        "every managed instance whatever its distribution, so citing it here would attribute "
        "an Amazon Linux or Windows host's patch state to this STIG"),
    "ORGANISATION": (
        "the check text turns on an approval, a documented requirement or the organisation's "
        "own configuration choice, which no read settles"),
})


@dataclass(frozen=True)
class Stig:
    """One STIG as DISA published it, and every rule in it."""
    key: str
    title: str                 # the XCCDF Benchmark title, verbatim
    benchmark_id: str          # the XCCDF Benchmark id
    version: int
    release: int
    benchmark_date: str        # the XCCDF release-info "Benchmark Date"
    developed_by: str          # from the STIG's own Overview
    source: str                # DISA download location (read by a person, never fetched)
    framework: Optional[str]   # the registry id, or None when nothing cites it
    rules: Dict[str, Rule]

    @property
    def edition(self) -> str:
        return f"V{self.version}R{self.release}"


#: Kubernetes STIG V2R6 -- vid -> (STIG id, severity, source, verdict, checks, detail).
KUBERNETES: Dict[str, Rule] = {
    "V-242376": ("CNTR-K8-000150", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242377": ("CNTR-K8-000160", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242378": ("CNTR-K8-000170", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242379": ("CNTR-K8-000180", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242380": ("CNTR-K8-000190", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242381": ("CNTR-K8-000220", "high", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242382": ("CNTR-K8-000270", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242383": ("CNTR-K8-000290", "high", API, NARROWED, ("K8S-NS-01",), "DEFAULT_NS_PODS_ONLY"),
    "V-242384": ("CNTR-K8-000300", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242385": ("CNTR-K8-000310", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242387": ("CNTR-K8-000330", "high", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242389": ("CNTR-K8-000350", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242390": ("CNTR-K8-000360", "high", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242391": ("CNTR-K8-000370", "high", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242392": ("CNTR-K8-000380", "high", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242393": ("CNTR-K8-000400", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242394": ("CNTR-K8-000410", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242395": ("CNTR-K8-000420", "medium", API, GAP, (), "DASHBOARD"),
    "V-242396": ("CNTR-K8-000430", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242397": ("CNTR-K8-000440", "high", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242398": ("CNTR-K8-000450", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242399": ("CNTR-K8-000460", "medium", CONTROL_PLANE, NOT_APPLICABLE, (), "PRE_1_26"),
    "V-242400": ("CNTR-K8-000470", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242402": ("CNTR-K8-000610", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242403": ("CNTR-K8-000700", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242404": ("CNTR-K8-000850", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242405": ("CNTR-K8-000860", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242406": ("CNTR-K8-000880", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242407": ("CNTR-K8-000890", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242408": ("CNTR-K8-000900", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242409": ("CNTR-K8-000910", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242410": ("CNTR-K8-000920", "medium", RECORD, PROCESS, (), "PPSM"),
    "V-242411": ("CNTR-K8-000930", "medium", RECORD, PROCESS, (), "PPSM"),
    "V-242412": ("CNTR-K8-000940", "medium", RECORD, PROCESS, (), "PPSM"),
    "V-242413": ("CNTR-K8-000950", "medium", RECORD, PROCESS, (), "PPSM"),
    "V-242414": ("CNTR-K8-000960", "medium", API, GAP, (), "HOSTPORT_BELOW_1024"),
    "V-242415": ("CNTR-K8-001160", "high", API, NARROWED, ("K8S-SEC-01",), "WORKLOAD_PODS_ONLY"),
    "V-242417": ("CNTR-K8-001360", "medium", API, PROCESS, (), "USER_POD_JUDGEMENT"),
    "V-242418": ("CNTR-K8-001400", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242419": ("CNTR-K8-001410", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242420": ("CNTR-K8-001420", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242421": ("CNTR-K8-001430", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242422": ("CNTR-K8-001440", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242423": ("CNTR-K8-001450", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242424": ("CNTR-K8-001460", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242425": ("CNTR-K8-001470", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242426": ("CNTR-K8-001480", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242427": ("CNTR-K8-001490", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242428": ("CNTR-K8-001500", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242429": ("CNTR-K8-001510", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242430": ("CNTR-K8-001520", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242431": ("CNTR-K8-001530", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242432": ("CNTR-K8-001540", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242433": ("CNTR-K8-001550", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242434": ("CNTR-K8-001620", "high", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242436": ("CNTR-K8-002000", "high", CONTROL_PLANE, NOT_APPLICABLE, (), "PRE_1_25"),
    "V-242437": ("CNTR-K8-002010", "high", API, NOT_APPLICABLE, (), "PRE_1_25"),
    "V-242438": ("CNTR-K8-002600", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242442": ("CNTR-K8-002700", "medium", API, GAP, (), "IMAGE_VERSIONS"),
    "V-242443": ("CNTR-K8-002720", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242444": ("CNTR-K8-003110", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242445": ("CNTR-K8-003120", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242446": ("CNTR-K8-003130", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242447": ("CNTR-K8-003140", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242448": ("CNTR-K8-003150", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242449": ("CNTR-K8-003160", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242450": ("CNTR-K8-003170", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242451": ("CNTR-K8-003180", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242452": ("CNTR-K8-003190", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242453": ("CNTR-K8-003200", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242454": ("CNTR-K8-003210", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242455": ("CNTR-K8-003220", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242456": ("CNTR-K8-003230", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242457": ("CNTR-K8-003240", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-242459": ("CNTR-K8-003260", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242460": ("CNTR-K8-003270", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242461": ("CNTR-K8-003280", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242462": ("CNTR-K8-003290", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242463": ("CNTR-K8-003300", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242464": ("CNTR-K8-003310", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242465": ("CNTR-K8-003320", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242466": ("CNTR-K8-003330", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-242467": ("CNTR-K8-003340", "medium", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-245541": ("CNTR-K8-001300", "medium", NODE, BLOCKED, (), "K8S_NODE"),
    "V-245542": ("CNTR-K8-002620", "high", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-245543": ("CNTR-K8-002630", "high", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-245544": ("CNTR-K8-002640", "high", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-254800": ("CNTR-K8-002011", "high", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-254801": ("CNTR-K8-002001", "high", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-274882": ("CNTR-K8-001162", "high", CONTROL_PLANE, BLOCKED, (), "K8S_CONTROL_PLANE"),
    "V-274883": ("CNTR-K8-001161", "high", API, PROCESS, (), "SENSITIVE_CONTENT_REVIEW"),
    "V-274884": ("CNTR-K8-001163", "medium", API, NARROWED, ("K8S-RBAC-03", "K8S-RBAC-02"), "RBAC_HALF_ONLY"),
}

#: DISA's own short rule titles for the Kubernetes STIG, a DISA work (see the module
#: docstring). Carried as identifiers; the discussion, check and fix text is not.
KUBERNETES_TITLES: Dict[str, str] = {
    "V-242376": "The Kubernetes Controller Manager must use TLS 1.2, at a minimum, to protect the confidentiality of sensitive data during electronic dissemination.",
    "V-242377": "The Kubernetes Scheduler must use TLS 1.2, at a minimum, to protect the confidentiality of sensitive data during electronic dissemination.",
    "V-242378": "The Kubernetes API Server must use TLS 1.2, at a minimum, to protect the confidentiality of sensitive data during electronic dissemination.",
    "V-242379": "The Kubernetes etcd must use TLS to protect the confidentiality of sensitive data during electronic dissemination.",
    "V-242380": "The Kubernetes etcd must use TLS to protect the confidentiality of sensitive data during electronic dissemination.",
    "V-242381": "The Kubernetes Controller Manager must create unique service accounts for each work payload.",
    "V-242382": "The Kubernetes API Server must enable Node,RBAC as the authorization mode.",
    "V-242383": "User-managed resources must be created in dedicated namespaces.",
    "V-242384": "The Kubernetes Scheduler must have secure binding.",
    "V-242385": "The Kubernetes Controller Manager must have secure binding.",
    "V-242387": "The Kubernetes Kubelet must have the \"readOnlyPort\" flag disabled.",
    "V-242389": "The Kubernetes API server must have the secure port set.",
    "V-242390": "The Kubernetes API server must have anonymous authentication disabled.",
    "V-242391": "The Kubernetes Kubelet must have anonymous authentication disabled.",
    "V-242392": "The Kubernetes kubelet must enable explicit authorization.",
    "V-242393": "Kubernetes Worker Nodes must not have sshd service running.",
    "V-242394": "Kubernetes Worker Nodes must not have the sshd service enabled.",
    "V-242395": "Kubernetes dashboard must not be enabled.",
    "V-242396": "Kubernetes Kubectl cp command must give expected access and results.",
    "V-242397": "The Kubernetes kubelet staticPodPath must not enable static pods.",
    "V-242398": "Kubernetes DynamicAuditing must not be enabled.",
    "V-242399": "Kubernetes DynamicKubeletConfig must not be enabled.",
    "V-242400": "The Kubernetes API server must have Alpha APIs disabled.",
    "V-242402": "The Kubernetes API Server must have an audit log path set.",
    "V-242403": "Kubernetes API Server must generate audit records that identify what type of event has occurred, identify the source of the event, contain the event results, identify any users, and identify any containers associated with the event.",
    "V-242404": "Kubernetes Kubelet must deny hostname override.",
    "V-242405": "The Kubernetes manifests must be owned by root.",
    "V-242406": "The Kubernetes KubeletConfiguration file must be owned by root.",
    "V-242407": "The Kubernetes KubeletConfiguration files must have file permissions set to 644 or more restrictive.",
    "V-242408": "The Kubernetes manifest files must have least privileges.",
    "V-242409": "Kubernetes Controller Manager must disable profiling.",
    "V-242410": "The Kubernetes API Server must enforce ports, protocols, and services (PPS) that adhere to the Ports, Protocols, and Services Management Category Assurance List (PPSM CAL).",
    "V-242411": "The Kubernetes Scheduler must enforce ports, protocols, and services (PPS) that adhere to the Ports, Protocols, and Services Management Category Assurance List (PPSM CAL).",
    "V-242412": "The Kubernetes Controllers must enforce ports, protocols, and services (PPS) that adhere to the Ports, Protocols, and Services Management Category Assurance List (PPSM CAL).",
    "V-242413": "The Kubernetes etcd must enforce ports, protocols, and services (PPS) that adhere to the Ports, Protocols, and Services Management Category Assurance List (PPSM CAL).",
    "V-242414": "The Kubernetes cluster must use non-privileged host ports for user pods.",
    "V-242415": "Secrets in Kubernetes must not be stored as environment variables.",
    "V-242417": "Kubernetes must separate user functionality.",
    "V-242418": "The Kubernetes API server must use approved cipher suites.",
    "V-242419": "Kubernetes API Server must have the SSL Certificate Authority set.",
    "V-242420": "Kubernetes Kubelet must have the SSL Certificate Authority set.",
    "V-242421": "Kubernetes Controller Manager must have the SSL Certificate Authority set.",
    "V-242422": "Kubernetes API Server must have a certificate for communication.",
    "V-242423": "Kubernetes etcd must enable client authentication to secure service.",
    "V-242424": "Kubernetes Kubelet must enable tlsPrivateKeyFile for client authentication to secure service.",
    "V-242425": "Kubernetes Kubelet must enable tlsCertFile for client authentication to secure service.",
    "V-242426": "Kubernetes etcd must enable client authentication to secure service.",
    "V-242427": "Kubernetes etcd must have a key file for secure communication.",
    "V-242428": "Kubernetes etcd must have a certificate for communication.",
    "V-242429": "Kubernetes etcd must have the SSL Certificate Authority set.",
    "V-242430": "Kubernetes etcd must have a certificate for communication.",
    "V-242431": "Kubernetes etcd must have a key file for secure communication.",
    "V-242432": "Kubernetes etcd must have peer-cert-file set for secure communication.",
    "V-242433": "Kubernetes etcd must have a peer-key-file set for secure communication.",
    "V-242434": "Kubernetes Kubelet must enable kernel protection.",
    "V-242436": "The Kubernetes API server must have the ValidatingAdmissionWebhook enabled.",
    "V-242437": "Kubernetes must have a pod security policy set.",
    "V-242438": "Kubernetes API Server must configure timeouts to limit attack surface.",
    "V-242442": "Kubernetes must remove old components after updated versions have been installed.",
    "V-242443": "Kubernetes must contain the latest updates as authorized by IAVMs, CTOs, DTMs, and STIGs.",
    "V-242444": "The Kubernetes component manifests must be owned by root.",
    "V-242445": "The Kubernetes component etcd must be owned by etcd.",
    "V-242446": "The Kubernetes conf files must be owned by root.",
    "V-242447": "The Kubernetes Kube Proxy kubeconfig must have file permissions set to 644 or more restrictive.",
    "V-242448": "The Kubernetes Kube Proxy kubeconfig must be owned by root.",
    "V-242449": "The Kubernetes Kubelet certificate authority file must have file permissions set to 644 or more restrictive.",
    "V-242450": "The Kubernetes Kubelet certificate authority must be owned by root.",
    "V-242451": "The Kubernetes component PKI must be owned by root.",
    "V-242452": "The Kubernetes kubelet KubeConfig must have file permissions set to 644 or more restrictive.",
    "V-242453": "The Kubernetes kubelet KubeConfig file must be owned by root.",
    "V-242454": "The Kubernetes kubeadm.conf must be owned by root.",
    "V-242455": "The Kubernetes kubeadm.conf must have file permissions set to 644 or more restrictive.",
    "V-242456": "The Kubernetes kubelet config must have file permissions set to 644 or more restrictive.",
    "V-242457": "The Kubernetes kubelet config must be owned by root.",
    "V-242459": "The Kubernetes etcd must have file permissions set to 644 or more restrictive.",
    "V-242460": "The Kubernetes admin kubeconfig must have file permissions set to 644 or more restrictive.",
    "V-242461": "Kubernetes API Server audit logs must be enabled.",
    "V-242462": "The Kubernetes API Server must be set to audit log max size.",
    "V-242463": "The Kubernetes API Server must be set to audit log maximum backup.",
    "V-242464": "The Kubernetes API Server audit log retention must be set.",
    "V-242465": "The Kubernetes API Server audit log path must be set.",
    "V-242466": "The Kubernetes PKI CRT must have file permissions set to 644 or more restrictive.",
    "V-242467": "The Kubernetes PKI keys must have file permissions set to 600 or more restrictive.",
    "V-245541": "Kubernetes Kubelet must not disable timeouts.",
    "V-245542": "Kubernetes API Server must disable basic authentication to protect information in transit.",
    "V-245543": "Kubernetes API Server must disable token authentication to protect information in transit.",
    "V-245544": "Kubernetes endpoints must use approved organizational certificate and key pair to protect information in transit.",
    "V-254800": "Kubernetes must have a Pod Security Admission control file configured.",
    "V-254801": "Kubernetes must enable PodSecurity admission controller on static pods and Kubelets.",
    "V-274882": "Kubernetes Secrets must be encrypted at rest.",
    "V-274883": "Sensitive information must be stored using Kubernetes Secrets or an external Secret store provider.",
    "V-274884": "Kubernetes must limit Secret access on a need-to-know basis.",
}

#: RHEL_9 -- vid -> (STIG id, severity, source, verdict, checks, detail).
RHEL_9: Dict[str, Rule] = {
    "V-257777": ("RHEL-09-211010", "high", PLATFORM, GAP, (), "PLATFORM"),
    "V-257778": ("RHEL-09-211015", "medium", PATCH, GAP, (), "PATCH"),
    "V-257779": ("RHEL-09-211020", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257781": ("RHEL-09-211030", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-257782": ("RHEL-09-211035", "low", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-257783": ("RHEL-09-211040", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-257784": ("RHEL-09-211045", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257785": ("RHEL-09-211050", "high", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-257786": ("RHEL-09-211055", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-257787": ("RHEL-09-212010", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257788": ("RHEL-09-212015", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257789": ("RHEL-09-212020", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257790": ("RHEL-09-212025", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257791": ("RHEL-09-212030", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257792": ("RHEL-09-212035", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257793": ("RHEL-09-212040", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257794": ("RHEL-09-212045", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257795": ("RHEL-09-212050", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257796": ("RHEL-09-212055", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257797": ("RHEL-09-213010", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257798": ("RHEL-09-213015", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257799": ("RHEL-09-213020", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257800": ("RHEL-09-213025", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257801": ("RHEL-09-213030", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257802": ("RHEL-09-213035", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257803": ("RHEL-09-213040", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257804": ("RHEL-09-213045", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257805": ("RHEL-09-213050", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257806": ("RHEL-09-213055", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257807": ("RHEL-09-213060", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257808": ("RHEL-09-213065", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257809": ("RHEL-09-213070", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257810": ("RHEL-09-213075", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257811": ("RHEL-09-213080", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257812": ("RHEL-09-213085", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257813": ("RHEL-09-213090", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257814": ("RHEL-09-213095", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257815": ("RHEL-09-213100", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-257816": ("RHEL-09-213105", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257817": ("RHEL-09-213110", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257818": ("RHEL-09-213115", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-257819": ("RHEL-09-214010", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257820": ("RHEL-09-214015", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257821": ("RHEL-09-214020", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257822": ("RHEL-09-214025", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257823": ("RHEL-09-214030", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-257824": ("RHEL-09-214035", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257825": ("RHEL-09-215010", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257826": ("RHEL-09-215015", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257827": ("RHEL-09-215020", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257828": ("RHEL-09-215025", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257830": ("RHEL-09-215035", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-257831": ("RHEL-09-215040", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257832": ("RHEL-09-215045", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257833": ("RHEL-09-215050", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257834": ("RHEL-09-215055", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257835": ("RHEL-09-215060", "high", PKG, GAP, (), "PACKAGE"),
    "V-257837": ("RHEL-09-215070", "medium", RECORD, PROCESS, (), "ORGANISATION"),
    "V-257838": ("RHEL-09-215075", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257839": ("RHEL-09-215080", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257840": ("RHEL-09-215085", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257841": ("RHEL-09-215090", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257842": ("RHEL-09-215095", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257843": ("RHEL-09-231010", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257844": ("RHEL-09-231015", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257845": ("RHEL-09-231020", "low", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257846": ("RHEL-09-231025", "low", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257847": ("RHEL-09-231030", "low", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257848": ("RHEL-09-231035", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257849": ("RHEL-09-231040", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-257850": ("RHEL-09-231045", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257851": ("RHEL-09-231050", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257852": ("RHEL-09-231055", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257854": ("RHEL-09-231065", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257855": ("RHEL-09-231070", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257856": ("RHEL-09-231075", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257857": ("RHEL-09-231080", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257858": ("RHEL-09-231085", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257859": ("RHEL-09-231090", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257860": ("RHEL-09-231095", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257861": ("RHEL-09-231100", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257862": ("RHEL-09-231105", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257863": ("RHEL-09-231110", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257864": ("RHEL-09-231115", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257865": ("RHEL-09-231120", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257866": ("RHEL-09-231125", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257867": ("RHEL-09-231130", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257868": ("RHEL-09-231135", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257869": ("RHEL-09-231140", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257870": ("RHEL-09-231145", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257871": ("RHEL-09-231150", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257872": ("RHEL-09-231155", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257873": ("RHEL-09-231160", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257874": ("RHEL-09-231165", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257875": ("RHEL-09-231170", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257876": ("RHEL-09-231175", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257877": ("RHEL-09-231180", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257878": ("RHEL-09-231185", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257879": ("RHEL-09-231190", "high", RECORD, PROCESS, (), "ORGANISATION"),
    "V-257880": ("RHEL-09-231195", "low", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257881": ("RHEL-09-231200", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257882": ("RHEL-09-232010", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257883": ("RHEL-09-232015", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257884": ("RHEL-09-232020", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257885": ("RHEL-09-232025", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257886": ("RHEL-09-232030", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257887": ("RHEL-09-232035", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257888": ("RHEL-09-232040", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-257889": ("RHEL-09-232045", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257890": ("RHEL-09-232050", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257891": ("RHEL-09-232055", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257892": ("RHEL-09-232060", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257893": ("RHEL-09-232065", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257894": ("RHEL-09-232070", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257895": ("RHEL-09-232075", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257896": ("RHEL-09-232080", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257897": ("RHEL-09-232085", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257898": ("RHEL-09-232090", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257899": ("RHEL-09-232095", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257900": ("RHEL-09-232100", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257901": ("RHEL-09-232105", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257902": ("RHEL-09-232110", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257903": ("RHEL-09-232115", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257904": ("RHEL-09-232120", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257905": ("RHEL-09-232125", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257906": ("RHEL-09-232130", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257907": ("RHEL-09-232135", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257908": ("RHEL-09-232140", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257909": ("RHEL-09-232145", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257910": ("RHEL-09-232150", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257911": ("RHEL-09-232155", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257912": ("RHEL-09-232160", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257913": ("RHEL-09-232165", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257914": ("RHEL-09-232170", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257915": ("RHEL-09-232175", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257916": ("RHEL-09-232180", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257917": ("RHEL-09-232185", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257918": ("RHEL-09-232190", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257919": ("RHEL-09-232195", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257920": ("RHEL-09-232200", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257921": ("RHEL-09-232205", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257922": ("RHEL-09-232210", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257923": ("RHEL-09-232215", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257924": ("RHEL-09-232220", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257925": ("RHEL-09-232225", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257926": ("RHEL-09-232230", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257927": ("RHEL-09-232235", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257928": ("RHEL-09-232240", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257929": ("RHEL-09-232245", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257930": ("RHEL-09-232250", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257931": ("RHEL-09-232255", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257932": ("RHEL-09-232260", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257934": ("RHEL-09-232270", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257935": ("RHEL-09-251010", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257936": ("RHEL-09-251015", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-257937": ("RHEL-09-251020", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-257939": ("RHEL-09-251030", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257940": ("RHEL-09-251035", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257941": ("RHEL-09-251040", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257942": ("RHEL-09-251045", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257943": ("RHEL-09-252010", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257944": ("RHEL-09-252015", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-257945": ("RHEL-09-252020", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257946": ("RHEL-09-252025", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257947": ("RHEL-09-252030", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257948": ("RHEL-09-252035", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257949": ("RHEL-09-252040", "medium", RECORD, PROCESS, (), "ORGANISATION"),
    "V-257950": ("RHEL-09-252045", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-257951": ("RHEL-09-252050", "medium", RECORD, PROCESS, (), "ORGANISATION"),
    "V-257953": ("RHEL-09-252060", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257954": ("RHEL-09-252065", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257955": ("RHEL-09-252070", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257956": ("RHEL-09-252075", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257957": ("RHEL-09-253010", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257958": ("RHEL-09-253015", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257959": ("RHEL-09-253020", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257960": ("RHEL-09-253025", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257961": ("RHEL-09-253030", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257962": ("RHEL-09-253035", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257963": ("RHEL-09-253040", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257964": ("RHEL-09-253045", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257965": ("RHEL-09-253050", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257966": ("RHEL-09-253055", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257967": ("RHEL-09-253060", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257968": ("RHEL-09-253065", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257969": ("RHEL-09-253070", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257970": ("RHEL-09-253075", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257971": ("RHEL-09-254010", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257972": ("RHEL-09-254015", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257973": ("RHEL-09-254020", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257974": ("RHEL-09-254025", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257975": ("RHEL-09-254030", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257976": ("RHEL-09-254035", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257977": ("RHEL-09-254040", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-257978": ("RHEL-09-255010", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257979": ("RHEL-09-255015", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-257980": ("RHEL-09-255020", "medium", PKG, GAP, (), "PACKAGE"),
    "V-257981": ("RHEL-09-255025", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257982": ("RHEL-09-255030", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257983": ("RHEL-09-255035", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257984": ("RHEL-09-255040", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257985": ("RHEL-09-255045", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257986": ("RHEL-09-255050", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257989": ("RHEL-09-255065", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257991": ("RHEL-09-255075", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257992": ("RHEL-09-255080", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257993": ("RHEL-09-255085", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257994": ("RHEL-09-255090", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257995": ("RHEL-09-255095", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257996": ("RHEL-09-255100", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-257997": ("RHEL-09-255105", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257998": ("RHEL-09-255110", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-257999": ("RHEL-09-255115", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258000": ("RHEL-09-255120", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-258001": ("RHEL-09-255125", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-258003": ("RHEL-09-255135", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258004": ("RHEL-09-255140", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258005": ("RHEL-09-255145", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258006": ("RHEL-09-255150", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258007": ("RHEL-09-255155", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258008": ("RHEL-09-255160", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258009": ("RHEL-09-255165", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258011": ("RHEL-09-255175", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258012": ("RHEL-09-271010", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258013": ("RHEL-09-271015", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258014": ("RHEL-09-271020", "medium", RECORD, PROCESS, (), "ORGANISATION"),
    "V-258015": ("RHEL-09-271025", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258016": ("RHEL-09-271030", "medium", RECORD, PROCESS, (), "ORGANISATION"),
    "V-258017": ("RHEL-09-271035", "medium", RECORD, PROCESS, (), "ORGANISATION"),
    "V-258018": ("RHEL-09-271040", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258019": ("RHEL-09-271045", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258020": ("RHEL-09-271050", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258021": ("RHEL-09-271055", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258022": ("RHEL-09-271060", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258023": ("RHEL-09-271065", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258024": ("RHEL-09-271070", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258025": ("RHEL-09-271075", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258026": ("RHEL-09-271080", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258027": ("RHEL-09-271085", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258028": ("RHEL-09-271090", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-258029": ("RHEL-09-271095", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258030": ("RHEL-09-271100", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258031": ("RHEL-09-271105", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258032": ("RHEL-09-271110", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258033": ("RHEL-09-271115", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258034": ("RHEL-09-291010", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258035": ("RHEL-09-291015", "medium", PKG, GAP, (), "PACKAGE"),
    "V-258036": ("RHEL-09-291020", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-258037": ("RHEL-09-291025", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258038": ("RHEL-09-291030", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258039": ("RHEL-09-291035", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258040": ("RHEL-09-291040", "medium", RECORD, PROCESS, (), "ORGANISATION"),
    "V-258041": ("RHEL-09-411010", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258042": ("RHEL-09-411015", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-258043": ("RHEL-09-411020", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258044": ("RHEL-09-411025", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-258045": ("RHEL-09-411030", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-258046": ("RHEL-09-411035", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-258047": ("RHEL-09-411040", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-258048": ("RHEL-09-411045", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-258049": ("RHEL-09-411050", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258050": ("RHEL-09-411055", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258051": ("RHEL-09-411060", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-258052": ("RHEL-09-411065", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-258053": ("RHEL-09-411070", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-258054": ("RHEL-09-411075", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258055": ("RHEL-09-411080", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258056": ("RHEL-09-411085", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258057": ("RHEL-09-411090", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258058": ("RHEL-09-411095", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-258059": ("RHEL-09-411100", "high", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-258060": ("RHEL-09-411105", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258061": ("RHEL-09-411110", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-258068": ("RHEL-09-412035", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258069": ("RHEL-09-412040", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258070": ("RHEL-09-412045", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258071": ("RHEL-09-412050", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258072": ("RHEL-09-412055", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258073": ("RHEL-09-412060", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258074": ("RHEL-09-412065", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258075": ("RHEL-09-412070", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258077": ("RHEL-09-412080", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258078": ("RHEL-09-431010", "high", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258079": ("RHEL-09-431015", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258080": ("RHEL-09-431020", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258081": ("RHEL-09-431025", "medium", PKG, GAP, (), "PACKAGE"),
    "V-258082": ("RHEL-09-431030", "medium", PKG, GAP, (), "PACKAGE"),
    "V-258083": ("RHEL-09-432010", "medium", PKG, GAP, (), "PACKAGE"),
    "V-258084": ("RHEL-09-432015", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258085": ("RHEL-09-432020", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258086": ("RHEL-09-432025", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258087": ("RHEL-09-432030", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258088": ("RHEL-09-432035", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258089": ("RHEL-09-433010", "medium", PKG, GAP, (), "PACKAGE"),
    "V-258090": ("RHEL-09-433015", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-258091": ("RHEL-09-611010", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258094": ("RHEL-09-611025", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258095": ("RHEL-09-611030", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258096": ("RHEL-09-611035", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258097": ("RHEL-09-611040", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258098": ("RHEL-09-611045", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258099": ("RHEL-09-611050", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258100": ("RHEL-09-611055", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258101": ("RHEL-09-611060", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258102": ("RHEL-09-611065", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258103": ("RHEL-09-611070", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258104": ("RHEL-09-611075", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258105": ("RHEL-09-611080", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-258106": ("RHEL-09-611085", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258107": ("RHEL-09-611090", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258109": ("RHEL-09-611100", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258110": ("RHEL-09-611105", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258111": ("RHEL-09-611110", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258112": ("RHEL-09-611115", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258113": ("RHEL-09-611120", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258114": ("RHEL-09-611125", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258115": ("RHEL-09-611130", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258116": ("RHEL-09-611135", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258117": ("RHEL-09-611140", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258118": ("RHEL-09-611145", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258120": ("RHEL-09-611155", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-258121": ("RHEL-09-611160", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258122": ("RHEL-09-611165", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258123": ("RHEL-09-611170", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258124": ("RHEL-09-611175", "medium", PKG, GAP, (), "PACKAGE"),
    "V-258125": ("RHEL-09-611180", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-258126": ("RHEL-09-611185", "medium", PKG, GAP, (), "PACKAGE"),
    "V-258127": ("RHEL-09-611190", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-258128": ("RHEL-09-611195", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258129": ("RHEL-09-611200", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258131": ("RHEL-09-631010", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258132": ("RHEL-09-631015", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258133": ("RHEL-09-631020", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258134": ("RHEL-09-651010", "medium", PKG, GAP, (), "PACKAGE"),
    "V-258135": ("RHEL-09-651015", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-258136": ("RHEL-09-651020", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258137": ("RHEL-09-651025", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258138": ("RHEL-09-651030", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258139": ("RHEL-09-651035", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258140": ("RHEL-09-652010", "medium", PKG, GAP, (), "PACKAGE"),
    "V-258141": ("RHEL-09-652015", "medium", PKG, GAP, (), "PACKAGE"),
    "V-258142": ("RHEL-09-652020", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-258143": ("RHEL-09-652025", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258144": ("RHEL-09-652030", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258146": ("RHEL-09-652040", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258147": ("RHEL-09-652045", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258148": ("RHEL-09-652050", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258149": ("RHEL-09-652055", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258150": ("RHEL-09-652060", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258151": ("RHEL-09-653010", "medium", PKG, GAP, (), "PACKAGE"),
    "V-258152": ("RHEL-09-653015", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-258153": ("RHEL-09-653020", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258154": ("RHEL-09-653025", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258155": ("RHEL-09-653030", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258156": ("RHEL-09-653035", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258157": ("RHEL-09-653040", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258158": ("RHEL-09-653045", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258159": ("RHEL-09-653050", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258160": ("RHEL-09-653055", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258161": ("RHEL-09-653060", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258162": ("RHEL-09-653065", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258163": ("RHEL-09-653070", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258164": ("RHEL-09-653075", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258165": ("RHEL-09-653080", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-258166": ("RHEL-09-653085", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-258167": ("RHEL-09-653090", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-258168": ("RHEL-09-653095", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258169": ("RHEL-09-653100", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258170": ("RHEL-09-653105", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258171": ("RHEL-09-653110", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-258173": ("RHEL-09-653120", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258174": ("RHEL-09-653125", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258175": ("RHEL-09-653130", "medium", PKG, GAP, (), "PACKAGE"),
    "V-258176": ("RHEL-09-654010", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258177": ("RHEL-09-654015", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258178": ("RHEL-09-654020", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258179": ("RHEL-09-654025", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258180": ("RHEL-09-654030", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258181": ("RHEL-09-654035", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258182": ("RHEL-09-654040", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258183": ("RHEL-09-654045", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258184": ("RHEL-09-654050", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258185": ("RHEL-09-654055", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258186": ("RHEL-09-654060", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258187": ("RHEL-09-654065", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258188": ("RHEL-09-654070", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258189": ("RHEL-09-654075", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258190": ("RHEL-09-654080", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258191": ("RHEL-09-654085", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258192": ("RHEL-09-654090", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258193": ("RHEL-09-654095", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258194": ("RHEL-09-654100", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258195": ("RHEL-09-654105", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258196": ("RHEL-09-654110", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258197": ("RHEL-09-654115", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258198": ("RHEL-09-654120", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258199": ("RHEL-09-654125", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258200": ("RHEL-09-654130", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258201": ("RHEL-09-654135", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258202": ("RHEL-09-654140", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258203": ("RHEL-09-654145", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258204": ("RHEL-09-654150", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258205": ("RHEL-09-654155", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258206": ("RHEL-09-654160", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258207": ("RHEL-09-654165", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258208": ("RHEL-09-654170", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258209": ("RHEL-09-654175", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258210": ("RHEL-09-654180", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258211": ("RHEL-09-654185", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258212": ("RHEL-09-654190", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258213": ("RHEL-09-654195", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258214": ("RHEL-09-654200", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258215": ("RHEL-09-654205", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258216": ("RHEL-09-654210", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258217": ("RHEL-09-654215", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258218": ("RHEL-09-654220", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258219": ("RHEL-09-654225", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258220": ("RHEL-09-654230", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258221": ("RHEL-09-654235", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258222": ("RHEL-09-654240", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258223": ("RHEL-09-654245", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258224": ("RHEL-09-654250", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258225": ("RHEL-09-654255", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258227": ("RHEL-09-654265", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258228": ("RHEL-09-654270", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258229": ("RHEL-09-654275", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258230": ("RHEL-09-671010", "high", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-258231": ("RHEL-09-671015", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-258232": ("RHEL-09-671020", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258233": ("RHEL-09-671025", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258234": ("RHEL-09-215100", "high", PKG, GAP, (), "PACKAGE"),
    "V-258236": ("RHEL-09-672020", "high", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-258241": ("RHEL-09-215105", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-258242": ("RHEL-09-672050", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-270174": ("RHEL-09-271011", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-270175": ("RHEL-09-232103", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-270176": ("RHEL-09-232104", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-270177": ("RHEL-09-255064", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-270178": ("RHEL-09-255070", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-270180": ("RHEL-09-433016", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-272488": ("RHEL-09-215101", "medium", PKG, GAP, (), "PACKAGE"),
    "V-272496": ("RHEL-09-431016", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-279936": ("RHEL-09-654097", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-288832": ("RHEL-09-654176", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-288833": ("RHEL-09-672055", "high", FILE, BLOCKED, (), "FILESYSTEM"),
}

#: RHEL_9 package rows -- vid -> (required state, package names).
RHEL_9_PACKAGES: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "V-257825": ("present", ("subscription-manager",)),
    "V-257827": ("absent", ("sendmail",)),
    "V-257828": ("absent", ("nfs-utils",)),
    "V-257831": ("absent", ("telnet-server",)),
    "V-257832": ("absent", ("gssproxy",)),
    "V-257833": ("absent", ("iprutils",)),
    "V-257834": ("absent", ("tuned",)),
    "V-257835": ("absent", ("tftp-server",)),
    "V-257838": ("present", ("openssl-pkcs11",)),
    "V-257839": ("present", ("gnutls-utils",)),
    "V-257840": ("present", ("nss-tools",)),
    "V-257841": ("present", ("rng-tools",)),
    "V-257842": ("present", ("s-nail",)),
    "V-257935": ("present", ("firewalld",)),
    "V-257943": ("present", ("chrony",)),
    "V-257954": ("present", ("libreswan",)),
    "V-257978": ("present", ("openssh-server",)),
    "V-257980": ("present", ("openssh-clients",)),
    "V-258035": ("present", ("usbguard",)),
    "V-258081": ("present", ("policycoreutils",)),
    "V-258082": ("present", ("policycoreutils-python-utils",)),
    "V-258083": ("present", ("sudo",)),
    "V-258089": ("present", ("fapolicyd",)),
    "V-258124": ("present", ("pcsc-lite",)),
    "V-258126": ("present", ("opensc",)),
    "V-258134": ("present", ("aide",)),
    "V-258140": ("present", ("rsyslog",)),
    "V-258141": ("present", ("rsyslog-gnutls",)),
    "V-258151": ("present", ("audit",)),
    "V-258175": ("present", ("audispd-plugins",)),
    "V-258234": ("present", ("crypto-policies",)),
    "V-272488": ("present", ("postfix",)),
}

#: RHEL_8 -- vid -> (STIG id, severity, source, verdict, checks, detail).
RHEL_8: Dict[str, Rule] = {
    "V-230221": ("RHEL-08-010000", "high", PLATFORM, GAP, (), "PLATFORM"),
    "V-230222": ("RHEL-08-010010", "medium", PATCH, GAP, (), "PATCH"),
    "V-230223": ("RHEL-08-010020", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230224": ("RHEL-08-010030", "high", RECORD, PROCESS, (), "ORGANISATION"),
    "V-230225": ("RHEL-08-010040", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230226": ("RHEL-08-010050", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230227": ("RHEL-08-010060", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230228": ("RHEL-08-010070", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230229": ("RHEL-08-010090", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230230": ("RHEL-08-010100", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-230231": ("RHEL-08-010110", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230232": ("RHEL-08-010120", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-230233": ("RHEL-08-010130", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230234": ("RHEL-08-010140", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230235": ("RHEL-08-010150", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230236": ("RHEL-08-010151", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230237": ("RHEL-08-010160", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230238": ("RHEL-08-010161", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230239": ("RHEL-08-010162", "medium", PKG, GAP, (), "PACKAGE"),
    "V-230240": ("RHEL-08-010170", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230241": ("RHEL-08-010171", "low", PKG, GAP, (), "PACKAGE"),
    "V-230243": ("RHEL-08-010190", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230244": ("RHEL-08-010200", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230245": ("RHEL-08-010210", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230246": ("RHEL-08-010220", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230247": ("RHEL-08-010230", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230248": ("RHEL-08-010240", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230249": ("RHEL-08-010250", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230250": ("RHEL-08-010260", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230251": ("RHEL-08-010290", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230252": ("RHEL-08-010291", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230253": ("RHEL-08-010292", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230257": ("RHEL-08-010300", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230258": ("RHEL-08-010310", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230259": ("RHEL-08-010320", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230260": ("RHEL-08-010330", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230261": ("RHEL-08-010340", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230262": ("RHEL-08-010350", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230263": ("RHEL-08-010360", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230264": ("RHEL-08-010370", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230265": ("RHEL-08-010371", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230266": ("RHEL-08-010372", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230267": ("RHEL-08-010373", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230268": ("RHEL-08-010374", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230269": ("RHEL-08-010375", "low", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230270": ("RHEL-08-010376", "low", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230271": ("RHEL-08-010380", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230272": ("RHEL-08-010381", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230273": ("RHEL-08-010390", "medium", PKG, GAP, (), "PACKAGE"),
    "V-230274": ("RHEL-08-010400", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230275": ("RHEL-08-010410", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230276": ("RHEL-08-010420", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230277": ("RHEL-08-010421", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230278": ("RHEL-08-010422", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230279": ("RHEL-08-010423", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230280": ("RHEL-08-010430", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230281": ("RHEL-08-010440", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230282": ("RHEL-08-010450", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230283": ("RHEL-08-010460", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230284": ("RHEL-08-010470", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230286": ("RHEL-08-010480", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230287": ("RHEL-08-010490", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230288": ("RHEL-08-010500", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230290": ("RHEL-08-010520", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230291": ("RHEL-08-010521", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230292": ("RHEL-08-010540", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230293": ("RHEL-08-010541", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230294": ("RHEL-08-010542", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230295": ("RHEL-08-010543", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230296": ("RHEL-08-010550", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230298": ("RHEL-08-010561", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-230299": ("RHEL-08-010570", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-230300": ("RHEL-08-010571", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230301": ("RHEL-08-010580", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230302": ("RHEL-08-010590", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-230303": ("RHEL-08-010600", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230304": ("RHEL-08-010610", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230305": ("RHEL-08-010620", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230306": ("RHEL-08-010630", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230307": ("RHEL-08-010640", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230308": ("RHEL-08-010650", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230310": ("RHEL-08-010670", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-230311": ("RHEL-08-010671", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230312": ("RHEL-08-010672", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-230313": ("RHEL-08-010673", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230314": ("RHEL-08-010674", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230315": ("RHEL-08-010675", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230316": ("RHEL-08-010680", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230317": ("RHEL-08-010690", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230318": ("RHEL-08-010700", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230319": ("RHEL-08-010710", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230320": ("RHEL-08-010720", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-230321": ("RHEL-08-010730", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230322": ("RHEL-08-010740", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230323": ("RHEL-08-010750", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230324": ("RHEL-08-010760", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230325": ("RHEL-08-010770", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230326": ("RHEL-08-010780", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230327": ("RHEL-08-010790", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230328": ("RHEL-08-010800", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-230329": ("RHEL-08-010820", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230330": ("RHEL-08-010830", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230332": ("RHEL-08-020010", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230333": ("RHEL-08-020011", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230334": ("RHEL-08-020012", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230335": ("RHEL-08-020013", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230336": ("RHEL-08-020014", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230337": ("RHEL-08-020015", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230338": ("RHEL-08-020016", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230339": ("RHEL-08-020017", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230340": ("RHEL-08-020018", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230341": ("RHEL-08-020019", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230342": ("RHEL-08-020020", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230343": ("RHEL-08-020021", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230344": ("RHEL-08-020022", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230345": ("RHEL-08-020023", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230346": ("RHEL-08-020024", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230347": ("RHEL-08-020030", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-230351": ("RHEL-08-020050", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230352": ("RHEL-08-020060", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-230354": ("RHEL-08-020080", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230355": ("RHEL-08-020090", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230356": ("RHEL-08-020100", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230357": ("RHEL-08-020110", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230358": ("RHEL-08-020120", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230359": ("RHEL-08-020130", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230360": ("RHEL-08-020140", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230361": ("RHEL-08-020150", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230362": ("RHEL-08-020160", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230363": ("RHEL-08-020170", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230364": ("RHEL-08-020180", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-230365": ("RHEL-08-020190", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230366": ("RHEL-08-020200", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230367": ("RHEL-08-020210", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-230369": ("RHEL-08-020230", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230370": ("RHEL-08-020231", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230371": ("RHEL-08-020240", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-230372": ("RHEL-08-020250", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230373": ("RHEL-08-020260", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230374": ("RHEL-08-020270", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-230375": ("RHEL-08-020280", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230376": ("RHEL-08-020290", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230377": ("RHEL-08-020300", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230378": ("RHEL-08-020310", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230379": ("RHEL-08-020320", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-230380": ("RHEL-08-020330", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230382": ("RHEL-08-020350", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230383": ("RHEL-08-020351", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230384": ("RHEL-08-020352", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-230385": ("RHEL-08-020353", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230386": ("RHEL-08-030000", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230387": ("RHEL-08-030010", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230388": ("RHEL-08-030020", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230389": ("RHEL-08-030030", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230390": ("RHEL-08-030040", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230392": ("RHEL-08-030060", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230393": ("RHEL-08-030061", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230394": ("RHEL-08-030062", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230395": ("RHEL-08-030063", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230396": ("RHEL-08-030070", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230397": ("RHEL-08-030080", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230398": ("RHEL-08-030090", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230399": ("RHEL-08-030100", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230400": ("RHEL-08-030110", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230401": ("RHEL-08-030120", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230402": ("RHEL-08-030121", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230403": ("RHEL-08-030122", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230404": ("RHEL-08-030130", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230405": ("RHEL-08-030140", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230406": ("RHEL-08-030150", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230407": ("RHEL-08-030160", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230408": ("RHEL-08-030170", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230409": ("RHEL-08-030171", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230410": ("RHEL-08-030172", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230411": ("RHEL-08-030180", "medium", PKG, GAP, (), "PACKAGE"),
    "V-230412": ("RHEL-08-030190", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230413": ("RHEL-08-030200", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230418": ("RHEL-08-030250", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230419": ("RHEL-08-030260", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230421": ("RHEL-08-030280", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230422": ("RHEL-08-030290", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230423": ("RHEL-08-030300", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230424": ("RHEL-08-030301", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230425": ("RHEL-08-030302", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230426": ("RHEL-08-030310", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230427": ("RHEL-08-030311", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230428": ("RHEL-08-030312", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230429": ("RHEL-08-030313", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230430": ("RHEL-08-030314", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230431": ("RHEL-08-030315", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230432": ("RHEL-08-030316", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230433": ("RHEL-08-030317", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230434": ("RHEL-08-030320", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230435": ("RHEL-08-030330", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230436": ("RHEL-08-030340", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230437": ("RHEL-08-030350", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230438": ("RHEL-08-030360", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230439": ("RHEL-08-030361", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230444": ("RHEL-08-030370", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230446": ("RHEL-08-030390", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230447": ("RHEL-08-030400", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230448": ("RHEL-08-030410", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230449": ("RHEL-08-030420", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230455": ("RHEL-08-030480", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230456": ("RHEL-08-030490", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230462": ("RHEL-08-030550", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230463": ("RHEL-08-030560", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230464": ("RHEL-08-030570", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230465": ("RHEL-08-030580", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230466": ("RHEL-08-030590", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230467": ("RHEL-08-030600", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230468": ("RHEL-08-030601", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230469": ("RHEL-08-030602", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230470": ("RHEL-08-030603", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230471": ("RHEL-08-030610", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230472": ("RHEL-08-030620", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230473": ("RHEL-08-030630", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230474": ("RHEL-08-030640", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-230475": ("RHEL-08-030650", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230476": ("RHEL-08-030660", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230477": ("RHEL-08-030670", "medium", PKG, GAP, (), "PACKAGE"),
    "V-230478": ("RHEL-08-030680", "medium", PKG, GAP, (), "PACKAGE"),
    "V-230479": ("RHEL-08-030690", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230480": ("RHEL-08-030700", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230481": ("RHEL-08-030710", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230482": ("RHEL-08-030720", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230483": ("RHEL-08-030730", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230484": ("RHEL-08-030740", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230485": ("RHEL-08-030741", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230486": ("RHEL-08-030742", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230487": ("RHEL-08-040000", "high", PKG, GAP, (), "PACKAGE"),
    "V-230488": ("RHEL-08-040001", "medium", PKG, GAP, (), "PACKAGE"),
    "V-230489": ("RHEL-08-040002", "medium", PKG, GAP, (), "PACKAGE"),
    "V-230491": ("RHEL-08-040004", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230492": ("RHEL-08-040010", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-230493": ("RHEL-08-040020", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230494": ("RHEL-08-040021", "low", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230495": ("RHEL-08-040022", "low", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230496": ("RHEL-08-040023", "low", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230497": ("RHEL-08-040024", "low", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230498": ("RHEL-08-040025", "low", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230499": ("RHEL-08-040026", "low", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230500": ("RHEL-08-040030", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230502": ("RHEL-08-040070", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-230503": ("RHEL-08-040080", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230504": ("RHEL-08-040090", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230505": ("RHEL-08-040100", "medium", PKG, GAP, (), "PACKAGE"),
    "V-230506": ("RHEL-08-040110", "medium", RECORD, PROCESS, (), "ORGANISATION"),
    "V-230507": ("RHEL-08-040111", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230508": ("RHEL-08-040120", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230509": ("RHEL-08-040121", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230510": ("RHEL-08-040122", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230511": ("RHEL-08-040123", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230512": ("RHEL-08-040124", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230513": ("RHEL-08-040125", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230514": ("RHEL-08-040126", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230515": ("RHEL-08-040127", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230516": ("RHEL-08-040128", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230517": ("RHEL-08-040129", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230518": ("RHEL-08-040130", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230519": ("RHEL-08-040131", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230520": ("RHEL-08-040132", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230521": ("RHEL-08-040133", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230522": ("RHEL-08-040134", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230523": ("RHEL-08-040135", "medium", PKG, GAP, (), "PACKAGE"),
    "V-230524": ("RHEL-08-040140", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-230525": ("RHEL-08-040150", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230526": ("RHEL-08-040160", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-230527": ("RHEL-08-040161", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230529": ("RHEL-08-040170", "high", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-230530": ("RHEL-08-040171", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230531": ("RHEL-08-040172", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230532": ("RHEL-08-040180", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-230533": ("RHEL-08-040190", "high", PKG, GAP, (), "PACKAGE"),
    "V-230534": ("RHEL-08-040200", "high", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-230535": ("RHEL-08-040210", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230536": ("RHEL-08-040220", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230537": ("RHEL-08-040230", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230538": ("RHEL-08-040240", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230539": ("RHEL-08-040250", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230540": ("RHEL-08-040260", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230541": ("RHEL-08-040261", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230542": ("RHEL-08-040262", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230543": ("RHEL-08-040270", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230544": ("RHEL-08-040280", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230545": ("RHEL-08-040281", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230546": ("RHEL-08-040282", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230547": ("RHEL-08-040283", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230548": ("RHEL-08-040284", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230549": ("RHEL-08-040285", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-230550": ("RHEL-08-040290", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-230551": ("RHEL-08-040300", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230552": ("RHEL-08-040310", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230553": ("RHEL-08-040320", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230554": ("RHEL-08-040330", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230555": ("RHEL-08-040340", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230556": ("RHEL-08-040341", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230557": ("RHEL-08-040350", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-230558": ("RHEL-08-040360", "high", RECORD, PROCESS, (), "ORGANISATION"),
    "V-230559": ("RHEL-08-040370", "medium", PKG, GAP, (), "PACKAGE"),
    "V-230560": ("RHEL-08-040380", "medium", PKG, GAP, (), "PACKAGE"),
    "V-230561": ("RHEL-08-040390", "medium", PKG, GAP, (), "PACKAGE"),
    "V-237640": ("RHEL-08-010163", "medium", PKG, GAP, (), "PACKAGE"),
    "V-237641": ("RHEL-08-010382", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-237642": ("RHEL-08-010383", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-237643": ("RHEL-08-010384", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244519": ("RHEL-08-010049", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244521": ("RHEL-08-010141", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244522": ("RHEL-08-010149", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244523": ("RHEL-08-010152", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244524": ("RHEL-08-010159", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244525": ("RHEL-08-010201", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244527": ("RHEL-08-010472", "low", PKG, GAP, (), "PACKAGE"),
    "V-244528": ("RHEL-08-010522", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244529": ("RHEL-08-010544", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244530": ("RHEL-08-010572", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-244531": ("RHEL-08-010731", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-244532": ("RHEL-08-010741", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-244533": ("RHEL-08-020025", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244534": ("RHEL-08-020026", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244535": ("RHEL-08-020031", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-244536": ("RHEL-08-020032", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-244538": ("RHEL-08-020081", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244539": ("RHEL-08-020082", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244541": ("RHEL-08-020332", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244542": ("RHEL-08-030181", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-244543": ("RHEL-08-030731", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244544": ("RHEL-08-040101", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-244545": ("RHEL-08-040136", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-244546": ("RHEL-08-040137", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-244547": ("RHEL-08-040139", "medium", PKG, GAP, (), "PACKAGE"),
    "V-244548": ("RHEL-08-040141", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-244549": ("RHEL-08-040159", "medium", PKG, GAP, (), "PACKAGE"),
    "V-244550": ("RHEL-08-040209", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-244551": ("RHEL-08-040239", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-244552": ("RHEL-08-040249", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-244553": ("RHEL-08-040279", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-244554": ("RHEL-08-040286", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-250315": ("RHEL-08-020027", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-250316": ("RHEL-08-020028", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-250317": ("RHEL-08-040259", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-251706": ("RHEL-08-010121", "high", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-251707": ("RHEL-08-010331", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-251708": ("RHEL-08-010341", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-251709": ("RHEL-08-010351", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-251710": ("RHEL-08-010359", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-251711": ("RHEL-08-010379", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-251712": ("RHEL-08-010385", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-251713": ("RHEL-08-020101", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-251716": ("RHEL-08-020104", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-251718": ("RHEL-08-040321", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-254520": ("RHEL-08-040400", "medium", RECORD, PROCESS, (), "ORGANISATION"),
    "V-256973": ("RHEL-08-010019", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-256974": ("RHEL-08-010358", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-257258": ("RHEL-08-020035", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-268322": ("RHEL-08-020331", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-272482": ("RHEL-08-010296", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-272483": ("RHEL-08-010297", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-272484": ("RHEL-08-010455", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274877": ("RHEL-08-030655", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-279929": ("RHEL-08-020360", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-279930": ("RHEL-08-010280", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-279931": ("RHEL-08-010275", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-279932": ("RHEL-08-010270", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-279933": ("RHEL-08-010015", "high", PKG, GAP, (), "PACKAGE"),
    "V-284947": ("RHEL-08-040287", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-284948": ("RHEL-08-040221", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-284949": ("RHEL-08-040222", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-288829": ("RHEL-08-010293", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-288830": ("RHEL-08-010287", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-288831": ("RHEL-08-030565", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
}

#: RHEL_8 package rows -- vid -> (required state, package names).
RHEL_8_PACKAGES: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "V-230239": ("absent", ("krb5-workstation",)),
    "V-230241": ("present", ("policycoreutils",)),
    "V-230273": ("present", ("openssl-pkcs11",)),
    "V-230411": ("present", ("audit",)),
    "V-230477": ("present", ("rsyslog",)),
    "V-230478": ("present", ("rsyslog-gnutls",)),
    "V-230487": ("absent", ("telnet-server",)),
    "V-230488": ("absent", ("abrt",)),
    "V-230489": ("absent", ("sendmail",)),
    "V-230505": ("present", ("firewalld",)),
    "V-230523": ("present", ("fapolicyd",)),
    "V-230533": ("absent", ("tftp-server",)),
    "V-230559": ("absent", ("gssproxy",)),
    "V-230560": ("absent", ("iprutils",)),
    "V-230561": ("absent", ("tuned",)),
    "V-237640": ("absent", ("krb5-server",)),
    "V-244527": ("present", ("rng-tools",)),
    "V-244547": ("present", ("usbguard",)),
    "V-244549": ("present", ("openssh-server",)),
    "V-279933": ("present", ("crypto-policies",)),
}

#: AMAZON_LINUX_2023 -- vid -> (STIG id, severity, source, verdict, checks, detail).
AMAZON_LINUX_2023: Dict[str, Rule] = {
    "V-273994": ("AZLX-23-000100", "high", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-273995": ("AZLX-23-000110", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-273996": ("AZLX-23-000115", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-273997": ("AZLX-23-000120", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-273998": ("AZLX-23-000125", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-273999": ("AZLX-23-000130", "high", PLATFORM, GAP, (), "PLATFORM"),
    "V-274000": ("AZLX-23-000135", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-274001": ("AZLX-23-000200", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274002": ("AZLX-23-000205", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274003": ("AZLX-23-000210", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274004": ("AZLX-23-000215", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274005": ("AZLX-23-000220", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274006": ("AZLX-23-000225", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274007": ("AZLX-23-000300", "high", PKG, GAP, (), "PACKAGE"),
    "V-274008": ("AZLX-23-000305", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274009": ("AZLX-23-000310", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274010": ("AZLX-23-000315", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274011": ("AZLX-23-000320", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274012": ("AZLX-23-001000", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274013": ("AZLX-23-001005", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274014": ("AZLX-23-001010", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274015": ("AZLX-23-001015", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274016": ("AZLX-23-001020", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274017": ("AZLX-23-001025", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274018": ("AZLX-23-001030", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-274019": ("AZLX-23-001035", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274020": ("AZLX-23-001040", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274021": ("AZLX-23-001045", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274022": ("AZLX-23-001050", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274023": ("AZLX-23-001055", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-274024": ("AZLX-23-001060", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274025": ("AZLX-23-001065", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-274026": ("AZLX-23-001070", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274027": ("AZLX-23-001075", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274028": ("AZLX-23-001080", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-274030": ("AZLX-23-001090", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274031": ("AZLX-23-001095", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274032": ("AZLX-23-001105", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274033": ("AZLX-23-001110", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274034": ("AZLX-23-001115", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274035": ("AZLX-23-001120", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274036": ("AZLX-23-001125", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274037": ("AZLX-23-001130", "medium", PKG, GAP, (), "PACKAGE"),
    "V-274038": ("AZLX-23-001180", "high", PKG, GAP, (), "PACKAGE"),
    "V-274039": ("AZLX-23-001185", "high", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-274040": ("AZLX-23-001195", "high", PKG, GAP, (), "PACKAGE"),
    "V-274042": ("AZLX-23-001205", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274043": ("AZLX-23-001210", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274044": ("AZLX-23-001215", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274045": ("AZLX-23-001220", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274046": ("AZLX-23-001225", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274047": ("AZLX-23-001230", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274048": ("AZLX-23-001235", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274049": ("AZLX-23-001240", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274050": ("AZLX-23-001245", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274051": ("AZLX-23-001250", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274052": ("AZLX-23-001255", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274058": ("AZLX-23-001285", "high", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274059": ("AZLX-23-001290", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274060": ("AZLX-23-001295", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274061": ("AZLX-23-001300", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274062": ("AZLX-23-001305", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274063": ("AZLX-23-001310", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274064": ("AZLX-23-001315", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-274065": ("AZLX-23-002000", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274066": ("AZLX-23-002005", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274067": ("AZLX-23-002015", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274068": ("AZLX-23-002020", "low", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274069": ("AZLX-23-002025", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274070": ("AZLX-23-002030", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274071": ("AZLX-23-002035", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274072": ("AZLX-23-002040", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274073": ("AZLX-23-002045", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274074": ("AZLX-23-002050", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274075": ("AZLX-23-002055", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274076": ("AZLX-23-002060", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274077": ("AZLX-23-002065", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274078": ("AZLX-23-002070", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274079": ("AZLX-23-002075", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274080": ("AZLX-23-002080", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274081": ("AZLX-23-002085", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274082": ("AZLX-23-002090", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274083": ("AZLX-23-002095", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274084": ("AZLX-23-002100", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274085": ("AZLX-23-002105", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274086": ("AZLX-23-002110", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274087": ("AZLX-23-002115", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274088": ("AZLX-23-002120", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274089": ("AZLX-23-002125", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274090": ("AZLX-23-002130", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274091": ("AZLX-23-002135", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274092": ("AZLX-23-002140", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274093": ("AZLX-23-002145", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274094": ("AZLX-23-002150", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274095": ("AZLX-23-002155", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274096": ("AZLX-23-002160", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274097": ("AZLX-23-002165", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274098": ("AZLX-23-002175", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274099": ("AZLX-23-002180", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274100": ("AZLX-23-002185", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274101": ("AZLX-23-002190", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274102": ("AZLX-23-002195", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274103": ("AZLX-23-002200", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274104": ("AZLX-23-002205", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274105": ("AZLX-23-002210", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274107": ("AZLX-23-002220", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274108": ("AZLX-23-002225", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274109": ("AZLX-23-002230", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274110": ("AZLX-23-002235", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274111": ("AZLX-23-002240", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274112": ("AZLX-23-002245", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274113": ("AZLX-23-002250", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274114": ("AZLX-23-002255", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274115": ("AZLX-23-002260", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274117": ("AZLX-23-002270", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274119": ("AZLX-23-002280", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274120": ("AZLX-23-002285", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274121": ("AZLX-23-002290", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274122": ("AZLX-23-002295", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274123": ("AZLX-23-002300", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274124": ("AZLX-23-002305", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274125": ("AZLX-23-002315", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274126": ("AZLX-23-002320", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274127": ("AZLX-23-002325", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274128": ("AZLX-23-002330", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274129": ("AZLX-23-002335", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274130": ("AZLX-23-002340", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274131": ("AZLX-23-002345", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274132": ("AZLX-23-002350", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274133": ("AZLX-23-002355", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274134": ("AZLX-23-002360", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274135": ("AZLX-23-002365", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274136": ("AZLX-23-002370", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274137": ("AZLX-23-002375", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274138": ("AZLX-23-002380", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274139": ("AZLX-23-002385", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274140": ("AZLX-23-002390", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274141": ("AZLX-23-002395", "low", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274142": ("AZLX-23-002396", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274143": ("AZLX-23-002400", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274144": ("AZLX-23-002405", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274145": ("AZLX-23-002410", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274146": ("AZLX-23-002415", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-274147": ("AZLX-23-002420", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274148": ("AZLX-23-002425", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-274149": ("AZLX-23-002430", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274150": ("AZLX-23-002435", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-274151": ("AZLX-23-002440", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274152": ("AZLX-23-002445", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274153": ("AZLX-23-002450", "high", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274154": ("AZLX-23-002455", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274155": ("AZLX-23-002460", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274156": ("AZLX-23-002465", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274157": ("AZLX-23-002470", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274158": ("AZLX-23-002475", "medium", OTHER, BLOCKED, (), "FILESYSTEM"),
    "V-274159": ("AZLX-23-002480", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-274160": ("AZLX-23-002485", "medium", ACCOUNT, BLOCKED, (), "FILESYSTEM"),
    "V-274161": ("AZLX-23-002489", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274162": ("AZLX-23-002490", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274163": ("AZLX-23-002495", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274164": ("AZLX-23-002500", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274165": ("AZLX-23-002505", "medium", FILEMODE, BLOCKED, (), "FILESYSTEM"),
    "V-274166": ("AZLX-23-002510", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274167": ("AZLX-23-002515", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274168": ("AZLX-23-002520", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274169": ("AZLX-23-002535", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274170": ("AZLX-23-002540", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274173": ("AZLX-23-002555", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-274175": ("AZLX-23-002565", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274177": ("AZLX-23-002575", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274178": ("AZLX-23-002580", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274179": ("AZLX-23-002585", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274180": ("AZLX-23-002590", "medium", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-274181": ("AZLX-23-002595", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-274182": ("AZLX-23-002600", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-274183": ("AZLX-23-002605", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274184": ("AZLX-23-002610", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274185": ("AZLX-23-002615", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274186": ("AZLX-23-002620", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-274187": ("AZLX-23-005000", "medium", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-283440": ("AZLX-23-001286", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-283441": ("AZLX-23-000050", "high", KERNEL, BLOCKED, (), "RUNTIME"),
    "V-283442": ("AZLX-23-001206", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-283443": ("AZLX-23-001211", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-283452": ("AZLX-23-001270", "high", FILE, BLOCKED, (), "FILESYSTEM"),
    "V-284944": ("AZLX-23-001041", "medium", SERVICE, BLOCKED, (), "SERVICE_INVENTORY"),
    "V-288814": ("AZLX-23-001260", "high", FILE, BLOCKED, (), "FILESYSTEM"),
}

#: AMAZON_LINUX_2023 package rows -- vid -> (required state, package names).
AMAZON_LINUX_2023_PACKAGES: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "V-274007": ("absent", ("vsftpd",)),
    "V-274008": ("absent", ("sendmail",)),
    "V-274009": ("absent", ("nfs-utils",)),
    "V-274010": ("absent", ("telnet-server",)),
    "V-274011": ("absent", ("gssproxy",)),
    "V-274012": ("present", ("sudo",)),
    "V-274017": ("present", ("audit",)),
    "V-274019": ("present", ("audispd-plugins",)),
    "V-274020": ("present", ("rsyslog",)),
    "V-274022": ("present", ("chrony",)),
    "V-274024": ("present", ("aide",)),
    "V-274027": ("present", ("firewalld",)),
    "V-274031": ("present", ("s-nail",)),
    "V-274032": ("present", ("libreswan",)),
    "V-274033": ("present", ("policycoreutils",)),
    "V-274034": ("present", ("pcsc-lite",)),
    "V-274035": ("present", ("rsyslog-openssl",)),
    "V-274036": ("present", ("opensc",)),
    "V-274037": ("present", ("openssl-pkcs11",)),
    "V-274038": ("present", ("openssh-server",)),
    "V-274040": ("present", ("crypto-policies",)),
}


#: Where DISA publishes each zip. No scheme: nothing here fetches it, and the zero-telemetry
#: guard rightly treats a URL literal in shipped code as an egress host.
_DL = "dl.dod.cyber.mil/wp-content/uploads/stigs/zip/"

STIGS: Tuple[Stig, ...] = (
    Stig("KUBERNETES", "Kubernetes Security Technical Implementation Guide",
         "Kubernetes_STIG", 2, 6, "01 Apr 2026", "DISA",
         _DL + "U_Kubernetes_V2R6_STIG.zip", FRAMEWORK_K8S, KUBERNETES),
    Stig("RHEL_9", "Red Hat Enterprise Linux 9 Security Technical Implementation Guide",
         "RHEL_9_STIG", 2, 10, "30 Sep 2026", "Red Hat and DISA",
         _DL + "U_RHEL_9_V2R10_STIG.zip", None, RHEL_9),
    Stig("RHEL_8", "Red Hat Enterprise Linux 8 Security Technical Implementation Guide",
         "RHEL_8_STIG", 2, 9, "30 Sep 2026", "DISA",
         _DL + "U_RHEL_8_V2R9_STIG.zip", None, RHEL_8),
    Stig("AMAZON_LINUX_2023", "Amazon Linux 2023 Security Technical Implementation Guide",
         "Amazon_Linux_2023_STIG", 1, 5, "30 Sep 2026", "Amazon and DISA",
         _DL + "U_Amazon_Linux_2023_V1R5_STIG.zip", None, AMAZON_LINUX_2023),
)

#: package rows of each operating-system STIG.
PACKAGES: Dict[str, Dict[str, Tuple[str, Tuple[str, ...]]]] = {
    "RHEL_9": RHEL_9_PACKAGES, "RHEL_8": RHEL_8_PACKAGES,
    "AMAZON_LINUX_2023": AMAZON_LINUX_2023_PACKAGES,
}

AWS_STATEMENT = (
    "DISA publishes no STIG for Amazon Web Services itself. Commercial cloud is covered by "
    "the Cloud Computing Mission Owner Security Requirements Guides (a Network SRG and an "
    "Operating System SRG): product-neutral requirements a mission owner meets, not rules "
    "stated against an AWS API, so no AWS control-plane check can cite them. The DISA STIG "
    "that names AWS is the Amazon Linux 2023 STIG, an operating-system STIG mapped here "
    "beside the RHEL 8 and RHEL 9 STIGs.")


def by_key(key: str) -> Stig:
    for s in STIGS:
        if s.key == key:
            return s
    raise KeyError(key)


def homes() -> Dict[str, str]:
    """check id -> the Kubernetes STIG rule it owns (and cites as ``DISA-STIG-K8S``). A check
    named by two rules cites the first in benchmark order."""
    out: Dict[str, str] = {}
    for vid, (_sid, _sev, _src, verdict, checks, _d) in KUBERNETES.items():
        if verdict in OWNING:
            for cid in checks:
                out.setdefault(cid, vid)
    return out


def cited_by(check_id: str) -> List[str]:
    """Every Kubernetes STIG rule ``check_id`` decides (owning verdicts only)."""
    return [vid for vid, row in KUBERNETES.items()
            if row[3] in OWNING and check_id in row[4]]


def counts(key: str) -> Dict[str, int]:
    """verdict -> number of rules, for one STIG."""
    out = {v: 0 for v in VERDICTS}
    for row in by_key(key).rules.values():
        out[row[3]] += 1
    return out


def by_source(key: str) -> Dict[str, int]:
    """source -> number of rules, for one STIG: the shape of the problem."""
    out: Dict[str, int] = {}
    for row in by_key(key).rules.values():
        out[row[2]] = out.get(row[2], 0) + 1
    return out
