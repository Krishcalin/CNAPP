#!/usr/bin/env python3
"""k8s_runner_checks.py — the Kubernetes checks the in-cluster runner's facts decide
(AccuKnox parity P2.4, with P5.7's shadow AI in clusters).

``engine/k8s_checks`` decides what the API shows. These decide what only a process inside
the cluster can see, from the facts the runner pushed (``engine/k8s_runner``):

  * K8S-NODE-01..10 and K8S-KUBELET-01..14: the worker-node section of the CIS Kubernetes
    Benchmark (4.1 files, 4.2 kubelet; edition 2.0, ``engine/k8s_node_cis``);
  * K8S-NVULN-01/02: CVEs in a node's OS packages, matched by the hub's own OSV pipeline;
  * K8S-IMG-01/02: CVEs in a RUNNING image, read from a node's container-runtime content
    store and joined to the pods that run it by digest (the registry plane's identity);
  * K8S-TLS-01..07: the TLS posture of in-cluster Services (a K8TLS equivalent);
  * K8S-SHAI-01/02: AI inference servers running in the cluster (shadow AI), and whether
    one answers another namespace without a credential.

NOT ESTABLISHED IS NOT CLEAN, AND NOT EVALUATED EITHER. With no runner report at all (or a
part switched off: the node scan, TLS probing, AI discovery) those checks do not run: the
scan carries a caveat naming them and the coverage ledger is untouched, as with no audit
feed. They emit no INFO rows, because a row counts as evaluation and would inflate the
posture coverage the letter grade is withheld on. Once a
runner reports, anything it should have seen and did not (a node that did not report, a
Service that did not answer, a running image no node read) is NOT EVALUATED and on the
ledger. A CVE check with no vulnerability bundle, or over an ecosystem the bundle has no
advisories for (Amazon Linux's are not in OSV), is a WARN that says so, never a PASS.

Pure: no I/O.
"""
from __future__ import annotations

import dataclasses
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from engine import aws_checkdef as D
from engine import k8s_cis, k8s_node_cis, k8s_probe, k8s_runner

Row = Tuple[str, str, str, str]               # (status, check id, resource, message)

_HARDEN = {"PCI-DSS": "2.2.6", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "CM-7"}
_CONFIG = {"PCI-DSS": "2.2", "HIPAA": "164.312(c)(1)", "SOC2": "CC7.1", "NIST": "CM-6"}
_ACCESS = {"PCI-DSS": "7.1.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-3"}
_PATCHING = {"PCI-DSS": "6.3.3", "HIPAA": "164.308(a)(5)(ii)(B)", "SOC2": "CC7.1",
             "NIST": "SI-2"}
_IN_TRANSIT = {"PCI-DSS": "4.2.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.7", "NIST": "SC-8"}
_KEYS = {"PCI-DSS": "3.6.4", "HIPAA": "164.312(a)(2)(iv)", "SOC2": "CC6.1", "NIST": "SC-12"}
_INVENTORY = {"PCI-DSS": "12.5.1", "HIPAA": "164.308(a)(1)(ii)(A)", "SOC2": "CC3.2",
              "NIST": "CM-8"}

_WHY = {
    "nodes": "The cluster runner lists nodes to know which must report a node scan, and "
             "vouches for each node report by the node's internal IP; without it no node "
             "fact is used.",
    "pods": "Lists pods: their IPs (so a probe reaches only the cluster's own addresses), "
            "the images they run by digest, and the containers that are inference servers.",
    "services": "Lists Services, the in-cluster endpoints whose TLS posture is probed and "
                "through which an inference server is reached.",
    "endpointslices": "Lists EndpointSlices, to refuse any Service whose endpoints are not "
                      "this cluster's own pods or nodes before a packet is sent.",
}
_RESOURCE = {"nodes": "nodes", "pods": "pods", "services": "services",
             "endpointslices": "endpointslices.discovery.k8s.io"}


def _perms(*reads: str) -> Tuple[D.Perm, ...]:
    return tuple(D.Perm(f"list {_RESOURCE[r]}", _WHY[r], provider="kubernetes") for r in reads)


#: The DaemonSet's node shell, through which every node fix is applied.
_NODE_SHELL = "kubectl debug node/<NODE> -it --image=busybox -- chroot /host"
_RESTART = "Restart the kubelet on the node: {shell} systemctl restart kubelet.".format(
    shell=_NODE_SHELL)


def _def(cid, section, severity, cis, compliance, reads, remediation, risk, impact, steps):
    comp = dict(compliance, **({k8s_cis.FRAMEWORK: cis} if cis else {}))
    return D.CheckDef(id=cid, section=section, severity=severity, compliance=comp,
                      remediation=remediation, risk=risk, impact=impact, steps=tuple(steps),
                      permissions=_perms(*reads), provider="kubernetes")


# ── 4.1: node files ──────────────────────────────────────────────────────────
_FILE_WHY = {
    "kubelet_service": ("the systemd unit that starts the kubelet, with the flags it runs "
                        "under", "change the flags the kubelet starts with: switch "
                        "authentication off, open the read-only port"),
    "proxy_kubeconfig": ("kube-proxy's kubeconfig, the credential kube-proxy uses against "
                         "the API server", "read or replace kube-proxy's credential, or "
                         "point kube-proxy at another API server"),
    "kubelet_kubeconfig": ("the kubelet's kubeconfig, which holds or points at the node's "
                           "own client credential", "read the node's credential and act as "
                           "the node against the API server"),
    "client_ca": ("the CA bundle the kubelet trusts to authenticate clients",
                  "add a CA of their own and present client certificates the kubelet "
                  "accepts as anyone"),
    "kubelet_config": ("the kubelet's configuration file", "switch off the kubelet's "
                       "authentication or authorization at its next restart"),
}


def _file_def(cid: str, number: str) -> D.CheckDef:
    role, what, ceiling = k8s_node_cis.FILE_RULES[number]
    desc, consequence = _FILE_WHY[role]
    label = k8s_node_cis.ROLE_LABEL[role]
    cond = " (if it exists)" if role == "proxy_kubeconfig" else ""
    if what == "mode":
        fix = f"{_NODE_SHELL} chmod {ceiling:o} <FILE>"
        risk = (f"{label[0].upper()}{label[1:]}{cond} is writable or readable more widely "
                f"than {ceiling:04o}. It is {desc}. Anyone on the node who can write it, or "
                f"read it where it holds a credential, can {consequence}. On a node that runs "
                f"other people's containers, a container escape often gives exactly that "
                f"access. The finding names the file and its mode.")
        steps = (f"Restrict it on the node: {fix}.",
                 "Re-run the node scan (it runs on its own schedule) and confirm the node "
                 "passes.")
        sev = "HIGH" if role == "kubelet_kubeconfig" else "MEDIUM"
    else:
        fix = f"{_NODE_SHELL} chown root:root <FILE>"
        risk = (f"{label[0].upper()}{label[1:]}{cond} is not owned by root:root. It is "
                f"{desc}. Its owner can change its permissions and its content whatever "
                f"the mode says, so an unprivileged account that owns it can {consequence}. "
                f"The finding names the file and its owner and group ids.")
        steps = (f"Give it to root on the node: {fix}.",
                 "Re-run the node scan and confirm the node passes.")
        sev = "MEDIUM"
    return _def(cid, "K8S-NODE", sev, number, _HARDEN, ("nodes",), fix, risk,
                f"Whoever controls {label} on the node can {consequence}.", steps)


_KUBELET_TEXT = {
    "4.2.1": ("HIGH", "authentication: anonymous: enabled: false",
              "The kubelet accepts anonymous requests. Its API on port 10250 serves pod "
              "listings, logs and, with authorization off, exec into every container on "
              "the node. An anonymous request that the authorizer then admits is a request "
              "from anyone who can reach the node's address.",
              "Unauthenticated requests reach the kubelet's API."),
    "4.2.2": ("HIGH", "authorization: mode: Webhook",
              "The kubelet authorizes every request (AlwaysAllow). Whoever authenticates, or "
              "anyone at all when anonymous authentication is on, can run commands in any "
              "container on the node through the kubelet's exec and run endpoints. They can "
              "also read every pod's logs and list every pod's spec.",
              "Every authenticated caller can execute in every container on the node."),
    "4.2.3": ("HIGH", "authentication: x509: clientCAFile: /etc/kubernetes/pki/ca.crt",
              "The kubelet has no client CA, so it cannot authenticate the API server or any "
              "other client by certificate. The API server's own requests to it (exec, logs, "
              "port-forward) then rely on whatever else authenticates, and a client "
              "presenting any certificate is not verified against the cluster's CA.",
              "Clients are not authenticated by certificate."),
    "4.2.4": ("MEDIUM", "readOnlyPort: 0",
              "The kubelet's read-only port is open. It needs no authentication at all. It "
              "serves every pod's full spec on the node (environment variables, mounted "
              "volume names, images) and node metrics to anything that can reach the "
              "port, including every pod on the cluster network.",
              "Anyone on the network reads every pod spec on the node."),
    "4.2.5": ("LOW", "streamingConnectionIdleTimeout: 5m",
              "Streaming connections to the kubelet (exec, attach, port-forward) never "
              "time out. A forgotten or hijacked session stays open with no time limit, and "
              "idle connections build up until they use all of the node's resources.",
              "Idle exec and port-forward sessions never close."),
    "4.2.6": ("LOW", "makeIPTablesUtilChains: true",
              "The kubelet does not manage its iptables utility chains. So the rules it "
              "relies on to drop martian and hairpin traffic are whatever the node happens "
              "to have. They become different from what the cluster's networking expects, "
              "without any warning.",
              "The node's packet filtering is not the cluster's."),
    "4.2.7": ("LOW", "remove --hostname-override from the kubelet's flags",
              "The kubelet's hostname is overridden, so the node registers under a name "
              "that differs from its hostname. TLS between the API server and the kubelet "
              "then verifies against a name the node's certificate may not carry. This "
              "leads operators to turn verification off.",
              "Node identity and certificate names stop matching."),
    "4.2.8": ("LOW", "eventRecordQPS: 5",
              "The kubelet's event rate is configured below zero, which no kubelet "
              "accepts as a limit. Events are the record of what happened on the node. With "
              "a broken setting, the node's events are not what the cluster expects.",
              "Node events may not be recorded as intended."),
    "4.2.9": ("MEDIUM", "tlsCertFile: <CERT> and tlsPrivateKeyFile: <KEY>",
              "The kubelet serves its API with a self-signed certificate it generates at "
              "start. Nothing can verify it, so the API server's connections to the kubelet "
              "(exec, logs) cannot detect an impostor on the path. Clients also get used to "
              "skipping verification for kubelets everywhere.",
              "The kubelet's identity cannot be verified by its clients."),
    "4.2.10": ("MEDIUM", "rotateCertificates: true",
               "Client certificate rotation is switched off. So the kubelet's credential "
               "against the API server is used until it expires, and then the node stops "
               "being part of the cluster. A stolen certificate stays valid for its whole "
               "lifetime.",
               "The node's credential is never rotated."),
    "4.2.11": ("MEDIUM", "featureGates: RotateKubeletServerCertificate: true",
               "The RotateKubeletServerCertificate gate is off, so the kubelet's serving "
               "certificate is not renewed through the cluster. It expires, or it was never "
               "issued by the cluster, and verification of the kubelet gets switched off "
               "to keep things working.",
               "The kubelet's serving certificate is not rotated."),
    "4.2.12": ("MEDIUM", "tlsCipherSuites: [TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, ...]",
               "The kubelet's TLS allows cipher suites outside the ECDHE AEAD set, or sets "
               "none and takes Go's defaults, which include CBC suites. A downgrade to a "
               "weaker suite weakens the confidentiality of exec and log streams, which "
               "carry whatever the workload prints and whatever an operator types.",
               "The kubelet's TLS can be negotiated down to weaker suites."),
    "4.2.13": ("LOW", "podPidsLimit: 4096",
               "No limit is set on the processes a pod may create. One pod can fork until "
               "the node runs out of process ids. This stops every other pod and the "
               "kubelet itself from starting anything. It is a denial of service from "
               "inside one container.",
               "One pod can use up all of the node's process ids."),
    "4.2.14": ("LOW", "seccompDefault: true",
               "The kubelet does not apply the container runtime's default seccomp profile "
               "to pods that ask for none. So those pods run Unconfined. They can make every "
               "system call, including the rarely used ones that most kernel exploits rely "
               "on.",
               "Pods without a profile can make every system call."),
}


def _kubelet_def(cid: str, number: str) -> D.CheckDef:
    sev, setting, risk, impact = _KUBELET_TEXT[number]
    edit = f"{_NODE_SHELL} vi /var/lib/kubelet/config.yaml"
    return _def(cid, "K8S-KUBELET", sev, number, _CONFIG, ("nodes",), edit,
                risk + " The finding names where the setting came from: a flag in the "
                "kubelet's unit, its config file, or the default when neither sets it.",
                impact,
                (f"Set it in the kubelet's config file on the node ({setting}), or remove "
                 f"the flag that overrides it from the kubelet's unit or environment file: "
                 f"{edit}.", _RESTART,
                 "Re-run the node scan and confirm the node passes."))


_FILE_IDS = {n: f"K8S-NODE-{i:02d}" for i, n in enumerate(k8s_node_cis.FILE_RULES, 1)}
_KUBELET_IDS = {n: f"K8S-KUBELET-{i:02d}" for i, n in enumerate(k8s_node_cis.KUBELET_RULES, 1)}

_UPGRADE = "kubectl set image deployment/<NAME> <CONTAINER>=<IMAGE>@<FIXED_DIGEST> -n <NS>"
_NODE_PATCH = f"{_NODE_SHELL} sh -c 'apt-get update && apt-get -y upgrade'"

_DEFS: List[D.CheckDef] = (
    [_file_def(cid, n) for n, cid in _FILE_IDS.items()]
    + [_kubelet_def(cid, n) for n, cid in _KUBELET_IDS.items()]
    + [
        _def("K8S-NVULN-01", "K8S-VULN", "CRITICAL", None, _PATCHING, ("nodes",), _NODE_PATCH,
             "An OS package installed on the node carries a CVE that CISA lists as "
             "exploited in real attacks. The node runs every pod scheduled to it and holds "
             "the kubelet's credential. An exploit that attackers already use against the "
             "node is a path to every workload on it and to the node's position in the "
             "cluster. "
             "Matched by MonitorCloud's own OSV pipeline against the packages the node's own "
             "package database lists.",
             "Compromise of the node by an exploit already in use.",
             ("Patch the package to the fixed version named in the finding, through the "
              "node image or the distribution's updates.",
              "Where nodes are immutable, roll the node pool to an image that carries the fix "
              "and drain the old nodes: kubectl drain <NODE> --ignore-daemonsets.",
              "Re-run the node scan and confirm the CVE no longer appears.")),
        _def("K8S-NVULN-02", "K8S-VULN", "HIGH", None, _PATCHING, ("nodes",), _NODE_PATCH,
             "An OS package installed on the node carries a CRITICAL or HIGH CVE for which "
             "the distribution already ships a fix. The update exists and the node does not "
             "have it yet. The exposure remains until someone decides to apply it. Nodes "
             "run for a long time and are shared by every workload scheduled to them, so a "
             "known weakness on one is a weakness under all of them.",
             "Exploitation of a weakness the vendor has already fixed.",
             ("Apply the available update, or roll the node pool to a patched image.",
              "Drain and replace nodes that cannot be patched in place: kubectl drain <NODE> "
              "--ignore-daemonsets.",
              "Re-run the node scan and confirm the node passes.")),
        _def("K8S-IMG-01", "K8S-VULN", "CRITICAL", None, _PATCHING, ("pods", "nodes"), _UPGRADE,
             "A RUNNING container's image carries a package with a CVE that CISA lists as "
             "exploited in real attacks. The image was read from the node's container "
             "runtime, not from a registry. So this is what is executing now, and it is "
             "matched by digest to the pods that run it. An exploit that is in use, against "
             "a workload that is running, is the first step of every path through that pod.",
             "Compromise of the workload by an exploit already in use.",
             ("Rebuild the image on a base and dependencies that carry the fix, and push it.",
              f"Roll the workloads named in the finding to the new digest: {_UPGRADE}.",
              "Re-run the scan and confirm the digest no longer runs.")),
        _def("K8S-IMG-02", "K8S-VULN", "HIGH", None, _PATCHING, ("pods", "nodes"), _UPGRADE,
             "A RUNNING container's image carries a CRITICAL or HIGH CVE in a package for "
             "which a fixed version exists. The image was read from the node's container "
             "runtime and matched by digest to the running pods. The fix exists and the "
             "workload still runs the version without it. Container images are rarely "
             "rebuilt once deployed, so these stay unless someone acts.",
             "Exploitation of a fixed weakness in a running workload.",
             ("Update the package in the image (a newer base image, or the dependency "
              "itself) and rebuild.",
              f"Roll out the new digest: {_UPGRADE}.",
              "Re-run the scan and confirm the finding is gone.")),
        _def("K8S-TLS-01", "K8S-TLS", "HIGH", None, _IN_TRANSIT,
             ("services", "endpointslices", "pods", "nodes"),
             "kubectl create secret tls <NAME> --cert=<NEW_CERT> --key=<NEW_KEY> -n <NS> "
             "--dry-run=client -o yaml | kubectl apply -f -",
             "An in-cluster Service presents a certificate that has expired. Every client "
             "that verifies certificates now fails. The usual reaction is to switch "
             "verification off. After that, anyone on the path can impersonate the service. "
             "Probed from inside the cluster at the Service's own address.",
             "Clients either fail or stop verifying the service.",
             ("Issue a new certificate for the Service's DNS names and replace the Secret it "
              "is served from.",
              "Restart the workload if it does not reload certificates on change: kubectl "
              "rollout restart deployment/<NAME> -n <NS>.",
              "Automate renewal (cert-manager or the platform's issuer) so it does not "
              "happen again.")),
        _def("K8S-TLS-02", "K8S-TLS", "MEDIUM", None, _IN_TRANSIT,
             ("services", "endpointslices", "pods", "nodes"),
             "kubectl create secret tls <NAME> --cert=<NEW_CERT> --key=<NEW_KEY> -n <NS> "
             "--dry-run=client -o yaml | kubectl apply -f -",
             f"An in-cluster Service presents a certificate that expires within "
             f"{k8s_probe.EXPIRY_WARN_DAYS} days. When it expires, verifying clients fail, "
             f"and the pressure to switch verification off comes at the worst time. The "
             f"finding gives the expiry date so the renewal can be scheduled first.",
             "An outage, or a downgrade to unverified TLS, when the certificate expires.",
             ("Renew the certificate before the date in the finding and replace the Secret.",
              "Automate renewal so the next one does not need a finding.")),
        _def("K8S-TLS-03", "K8S-TLS", "MEDIUM", None, _IN_TRANSIT,
             ("services", "endpointslices", "pods", "nodes"),
             "kubectl edit configmap <SERVER_CONFIG> -n <NS>",
             "An in-cluster Service accepts TLS 1.0 or TLS 1.1. Both are deprecated (RFC "
             "8996). They rely on SHA-1 and CBC constructions with known attacks. A "
             "client that can be forced down to them gets weaker confidentiality and "
             "integrity than TLS 1.2 gives. A version the runner's own TLS library could "
             "not offer is reported as untested, never as refused.",
             "Connections can be negotiated down to deprecated protocols.",
             ("Set the server's minimum protocol version to TLS 1.2 in its configuration.",
              "Roll the workload and re-run the scan to confirm the versions are refused.")),
        _def("K8S-TLS-04", "K8S-TLS", "MEDIUM", None, _IN_TRANSIT,
             ("services", "endpointslices", "pods", "nodes"),
             "kubectl edit configmap <SERVER_CONFIG> -n <NS>",
             "An in-cluster Service completes a handshake with a weak cipher suite offered "
             "on its own: 3DES (Sweet32), RC4, static RSA key exchange with no forward "
             "secrecy (a key compromise decrypts every recorded session), or CBC suites "
             "with a SHA-1 MAC. The finding names which families the server accepted.",
             "Recorded traffic can be decrypted, or connections downgraded.",
             ("Restrict the server to ECDHE key exchange with AES-GCM or ChaCha20-Poly1305.",
              "Roll the workload and re-run the scan to confirm the families are refused.")),
        _def("K8S-TLS-05", "K8S-TLS", "LOW", None, _IN_TRANSIT,
             ("services", "endpointslices", "pods", "nodes"),
             "kubectl create secret tls <NAME> --cert=<NEW_CERT> --key=<NEW_KEY> -n <NS> "
             "--dry-run=client -o yaml | kubectl apply -f -",
             "An in-cluster Service's certificate names neither the Service's DNS names "
             "(<svc>, <svc>.<ns>, <svc>.<ns>.svc, and the cluster domain form) nor the "
             "address it answers on. A client that verifies the name fails, so clients are "
             "configured not to verify it. That is the setting an impostor on the path "
             "relies on.",
             "Clients cannot verify they reached the right service.",
             ("Issue a certificate whose subject alternative names include the Service's "
              "DNS names, and replace the Secret.",
              "Re-run the scan and confirm the Service passes.")),
        _def("K8S-TLS-06", "K8S-TLS", "LOW", None, _IN_TRANSIT,
             ("services", "endpointslices", "pods", "nodes"),
             "kubectl edit service <NAME> -n <NS>",
             "An in-cluster Service outside the system namespaces answers plaintext HTTP. "
             "The runner's TLS handshake was answered with an HTTP response. Everything it "
             "serves, including tokens and session cookies, crosses the cluster network "
             "unencrypted. Any pod on a node in the path, and anything that can mirror "
             "traffic, can read it.",
             "Credentials and data cross the cluster network unencrypted.",
             ("Serve the API over TLS (in the workload, or with a service mesh's mutual TLS).",
              "Re-run the scan and confirm the port answers a TLS handshake.")),
        _def("K8S-TLS-07", "K8S-TLS", "MEDIUM", None, _KEYS,
             ("services", "endpointslices", "pods", "nodes"),
             "kubectl create secret tls <NAME> --cert=<NEW_CERT> --key=<NEW_KEY> -n <NS> "
             "--dry-run=client -o yaml | kubectl apply -f -",
             "An in-cluster Service's certificate is signed with MD5 or SHA-1, or carries an "
             "RSA key shorter than 2048 bits. Collisions in both digests are practical, and "
             "short RSA keys can realistically be factored. So the certificate does not "
             "prove the service's identity as strongly as a client assumes.",
             "The service's identity can be forged.",
             ("Reissue the certificate with SHA-256 or better and an RSA key of at least 2048 "
              "bits (or an ECDSA P-256 key), and replace the Secret.",
              "Re-run the scan and confirm the Service passes.")),
        _def("K8S-SHAI-01", "K8S-SHADOW-AI", "MEDIUM", None, _INVENTORY,
             ("pods", "services", "endpointslices"),
             f"kubectl label namespace <NS> {k8s_probe.AI_DECLARED_LABEL}=true",
             "A self-hosted AI inference server runs in the cluster (Ollama, vLLM, NVIDIA "
             "Triton, Hugging Face TGI, LocalAI or a llama.cpp server), and nobody has "
             "declared it. It was recognised by its image or command and, where it "
             "answered, by its own version endpoint. That is shadow AI: models, prompts and "
             "whatever data they are given, running without the review an AI service would "
             "get. Declaring "
             f"it (the {k8s_probe.AI_DECLARED_LABEL}=true label on the pod or its namespace) "
             "is the cluster's equivalent of SHAI-01's declared AI owners.",
             "AI the security team does not know about, with whatever data it is given.",
             ("Find who runs it: kubectl get pod <POD> -n <NS> -o jsonpath="
              "'{.metadata.ownerReferences}'.",
              "If it is approved, declare it: kubectl label namespace <NS> "
              f"{k8s_probe.AI_DECLARED_LABEL}=true. If it is not, remove it.",
              "Re-run the scan and confirm the server is declared or gone.")),
        _def("K8S-SHAI-02", "K8S-SHADOW-AI", "HIGH", None, _ACCESS,
             ("pods", "services", "endpointslices"),
             "kubectl apply -n <NS> -f deny-cross-namespace.yaml",
             "An AI inference server answered the runner, from another namespace, on an "
             "endpoint that requires a credential when one is configured (its model listing). "
             "So anything in the cluster can use it. It can run prompts at the cluster's "
             "cost and read the models it serves. On Ollama and LocalAI it can pull, replace "
             "or delete models, which is how a poisoned model is put in place. Only a "
             "documented GET was sent, never a prompt.",
             "Anyone in the cluster can use, and on some servers change, the model server.",
             ("Require a credential on the server (vLLM --api-key, LocalAI API_KEY, an "
              "authenticating proxy in front of Ollama).",
              "Restrict who can reach it with a NetworkPolicy that admits only its clients' "
              "namespaces: kubectl apply -n <NS> -f deny-cross-namespace.yaml.",
              "Re-run the scan and confirm the listing is refused.")),
    ])

DEFS: Dict[str, D.CheckDef] = {d.id: d for d in _DEFS}
D.register(*DEFS.values())

#: The CIS recommendations these checks decide, by check id (k8s_cis.where() is "node").
CIS_DECIDED = {d.id: d.compliance[k8s_cis.FRAMEWORK] for d in _DEFS
               if k8s_cis.FRAMEWORK in d.compliance}

_NODE_IDS = tuple(_FILE_IDS.values()) + tuple(_KUBELET_IDS.values())
_NVULN = ("K8S-NVULN-01", "K8S-NVULN-02")
_IMG = ("K8S-IMG-01", "K8S-IMG-02")
_TLS = tuple(f"K8S-TLS-0{i}" for i in range(1, 8))
_AI = ("K8S-SHAI-01", "K8S-SHAI-02")


# ── evaluation ───────────────────────────────────────────────────────────────
class Ledger:
    """Where the evaluation records what it could not cover. ``note(cid, why)`` is a GAP:
    something the runner should have seen and did not, which the caller writes onto the
    scan's coverage manifest. ``skip(cids, why)`` is a part the operator did not deploy or
    switched off: those checks are not run at all and the scan carries a caveat saying so.
    They are neither evaluated (an INFO row would count as evaluation and inflate the
    posture coverage the grade is withheld on) nor missing (the cluster is not penalised
    for an opt-in it did not take)."""

    def __init__(self):
        self.gaps: Dict[str, List[str]] = {}
        self.skipped: set = set()
        self.caveats: List[str] = []

    def note(self, cid: str, why: str) -> None:
        reasons = self.gaps.setdefault(cid, [])
        if why not in reasons:
            reasons.append(why)

    def skip(self, cids: Iterable[str], why: str) -> None:
        cids = [c for c in cids if c not in self.skipped]
        if not cids:
            return
        self.skipped.update(cids)
        self.caveats.append(f"{len(cids)} in-cluster runner check(s) were not run "
                            f"({', '.join(sorted(cids)[:3])}{', ...' if len(cids) > 3 else ''}): "
                            f"{why}")

    def as_dict(self) -> Dict[str, str]:
        return {cid: "; ".join(r[:5]) + (f"; and {len(r) - 5} more" if len(r) > 5 else "")
                for cid, r in self.gaps.items()}


def _node_id(uid: str, name: str) -> str:
    return f"k8s:{uid}:_:Node:{name}"


def _not_established(cids: Iterable[str], why: str, ledger: Ledger) -> List[Row]:
    """A part that was not deployed or is switched off: no rows, a scan caveat."""
    ledger.skip(cids, why)
    return []


def _gap(cids: Iterable[str], resource: str, why: str, ledger: Ledger) -> List[Row]:
    rows = []
    for cid in cids:
        ledger.note(cid, why)
        rows.append(("INFO", cid, resource, f"NOT EVALUATED — {why}"))
    return rows


def corroborate(facts: k8s_runner.RunnerFacts, pods: Optional[Sequence[Mapping]]
                ) -> Dict[str, k8s_runner.NodeView]:
    """The node views with each node report checked against the HUB'S OWN pod list (read by
    the connector, not by the runner): a report is used only when some pod the API server
    shows is on that node at that host IP, which the node scan's own DaemonSet pod always
    is. A report nothing corroborates (forged, or from a node the connector does not see) is
    a gap, so a token that can push cannot also vouch for what it pushed. With no pod list,
    nothing can be corroborated and every report is a gap."""
    on = {((p.get("spec") or {}).get("nodeName"), (p.get("status") or {}).get("hostIP"))
          for p in pods or ()}
    out = {}
    for name, v in facts.nodes.items():
        if v.report is not None and pods is None:
            v = k8s_runner.NodeView(name, v.info, None, "the hub's own pod list was not "
                                    "read, so the node's report cannot be corroborated")
        elif v.report is not None and (name, v.report.node) not in on:
            v = k8s_runner.NodeView(name, v.info, None, f"the hub's own pod list shows no pod "
                                    f"on {name} at {v.report.node}, so its report is not "
                                    f"corroborated")
        out[name] = v
    return out


def _nodes(facts: k8s_runner.RunnerFacts, uid: str, cluster_id: str, ledger: Ledger,
           feed) -> List[Row]:
    cids = _NODE_IDS + _NVULN
    if facts.cluster is None:
        return _gap(cids, cluster_id, facts.cluster_gap, ledger)
    if not facts.node_scan:
        return _not_established(cids, "the in-cluster runner's node scan is not enabled "
                                f"(nodeScan.enabled in {k8s_runner.RUNNER_CHART})", ledger)
    if not facts.nodes:
        read = (facts.cluster.facts.get("reads") or {}).get("nodes") or "not read"
        return _gap(cids, cluster_id, f"the cluster runner listed no nodes (the node list "
                    f"{'was empty' if read == 'ok' else read})", ledger)
    rows: List[Row] = []
    for view in facts.nodes.values():
        res = _node_id(uid, view.name)
        if view.report is None:
            rows += _gap(cids, res, f"node {view.name}: {view.gap}", ledger)
            continue
        f = view.report.facts
        cis = f.get("cis") or {}
        if cis.get("state") not in ("read", "partial"):
            rows += _gap(_NODE_IDS, res, f"node {view.name}: the CIS facts were not read "
                         f"({cis.get('reason') or 'no reason given'})", ledger)
        else:
            for number, cid in _FILE_IDS.items():
                status, msg = k8s_node_cis.evaluate_file(number, cis.get("files") or {})
                if msg.startswith("NOT EVALUATED"):
                    ledger.note(cid, f"node {view.name}: {msg[len('NOT EVALUATED — '):]}")
                rows.append((status, cid, res, msg))
            for number, cid in _KUBELET_IDS.items():
                status, msg = k8s_node_cis.evaluate_kubelet(number, cis.get("kubelet") or {})
                if msg.startswith("NOT EVALUATED"):
                    ledger.note(cid, f"node {view.name}: {msg[len('NOT EVALUATED — '):]}")
                rows.append((status, cid, res, msg))
        rows += _vuln_rows(_NVULN, res, f"node {view.name}", f.get("packages") or {},
                           f.get("os"), feed, ledger)
    for name in facts.unmatched:
        ledger.note(_NODE_IDS[0], f"a node report for {name}, which the cluster's node "
                                  f"list does not hold, was not used")
    return rows


# ── CVE matching ─────────────────────────────────────────────────────────────
def _feed(vuln_bundle):
    from engine import gcp_osvuln          # the hub's bundle -> an indexed OSV feed
    return gcp_osvuln.feed_from_bundle(vuln_bundle)


def _covered_ecosystems(feed) -> set:
    """The ecosystems the bundle holds any advisory for (canonical keys)."""
    held = getattr(feed.osv, "ecosystems", None)     # a feed read from the on-disk index
    if callable(held):
        return set(held())
    by_name = getattr(feed.osv, "_by_name", None) or {}
    return {eco for eco, _name in by_name}


def _vuln_rows(cids: Tuple[str, str], resource: str, what: str, packages: Mapping, os_,
               feed, ledger: Ledger, *, extra: str = "") -> List[Row]:
    from engine import aws_sidescan as S
    kev_id, fix_id = cids
    state = packages.get("state")
    if state not in ("read", "partial"):
        return _gap(cids, resource, f"{what}: the package inventory was not read "
                    f"({packages.get('reason') or state or 'no reason given'})", ledger)
    pkgs = k8s_runner.packages_of(packages.get("items") or [])
    n = int(packages.get("items_total") or len(pkgs))
    cut = (f"; the inventory holds {n} packages and {len(pkgs)} were sent"
           if packages.get("items_truncated") else "")
    if cut:
        ledger.note(kev_id, f"{what}: the package inventory was cut{cut}")
    if feed is None or feed.osv is None:
        return [("WARN", cid, resource,
                 f"{n} packages inventoried on {what}, not matched: the hub holds no "
                 f"vulnerability bundle (OSV records), so its CVEs are not established{cut}")
                for cid in cids]
    ecos = {S._eco_key(p.ecosystem) for p in pkgs if p.ecosystem}
    covered = _covered_ecosystems(feed)
    if not pkgs:
        return [("WARN", cid, resource, f"{what}: the inventory holds no package, so no CVE "
                 f"can be matched (a static binary's own dependencies are not inventoried)")
                for cid in cids]
    uncovered = sorted(e for e in ecos if e not in covered)
    if any(not p.ecosystem for p in pkgs):
        uncovered.append("packages with no OSV ecosystem")
    if os_ and (os_.get("id") == "amzn" or not os_.get("ecosystem")):
        uncovered.append(f"{os_.get('id')} {os_.get('version_id')} (no OSV ecosystem)")
    matches = S.match_vulns(pkgs, feed.osv, feed.epss, feed.kev, feed.exploits, nvd=feed.nvd)
    kev = sorted({m.cve for m in matches if m.kev})
    fixable = sorted({f"{m.cve} ({m.package} {m.installed_version} -> {m.fixed_version})"
                      for m in matches if m.fixed_version and m.severity in ("CRITICAL", "HIGH")})
    rows: List[Row] = []
    tail = f" {extra}" if extra else ""
    if kev:
        rows.append(("FAIL", kev_id, resource, f"{what}: known-exploited CVEs installed: "
                     f"{', '.join(kev[:10])}{' …' if len(kev) > 10 else ''} "
                     f"({len(kev)}){tail}"))
    if fixable:
        rows.append(("FAIL", fix_id, resource, f"{what}: {len(fixable)} critical/high CVEs "
                     f"with a fix available, e.g. {'; '.join(fixable[:5])}{tail}"))
    for cid, found in ((kev_id, kev), (fix_id, fixable)):
        if found:
            continue
        if uncovered:
            rows.append(("WARN", cid, resource, f"{what}: none found, but not established for "
                         f"{', '.join(sorted(set(uncovered)))}: the bundle has no advisories "
                         f"for it{cut}"))
        elif cut:
            rows.append(("WARN", cid, resource, f"{what}: none found in the packages sent{cut}"))
        else:
            rows.append(("PASS", cid, resource, f"{what}: none among {n} packages{tail}"))
    return rows


# ── running images ───────────────────────────────────────────────────────────
def running_images(pods: Sequence[Mapping]) -> Tuple[Dict[str, List[str]], List[str]]:
    """PURE. ``({"<repository>@sha256:...": ["ns/pod", ...]}, [containers with no digest])``
    from the pods' container statuses. The key is the registry plane's image identity."""
    out: Dict[str, List[str]] = {}
    nodigest: List[str] = []
    for p in pods or ():
        meta = p.get("metadata") or {}
        who = f"{meta.get('namespace')}/{meta.get('name')}"
        st = p.get("status") or {}
        for cs in (st.get("containerStatuses") or []) + (st.get("initContainerStatuses") or []):
            ref = str(cs.get("imageID") or "")
            for prefix in ("docker-pullable://", "docker://"):
                if ref.startswith(prefix):
                    ref = ref[len(prefix):]
            if "@sha256:" not in ref:
                if cs.get("state", {}).get("running") is not None:
                    nodigest.append(f"{who} ({cs.get('name')})")
                continue
            pods_of = out.setdefault(ref, [])
            if who not in pods_of:
                pods_of.append(who)
    return out, nodigest


def _image_reason(facts: k8s_runner.RunnerFacts, digest: str) -> str:
    for view in facts.nodes.values():
        if view.report is None:
            continue
        for m in (view.report.facts.get("images") or {}).get("manifests") or []:
            if digest == m.get("digest") or digest in (m.get("aliases") or []):
                if m.get("state") != "scanned":
                    return (f"node {view.name} holds it but did not read it "
                            f"({m.get('reason') or m.get('state')})")
    states = sorted({(v.report.facts.get("images") or {}).get("reason") or ""
                     for v in facts.nodes.values() if v.report is not None
                     and (v.report.facts.get("images") or {}).get("state") != "read"} - {""})
    if states:
        return "no node read its content store: " + "; ".join(states[:3])
    return ("no node reported its content: the image may be held by a runtime other than "
            "containerd, its layers discarded after unpacking, or it ran on a node that did "
            "not report")


def _images(facts: k8s_runner.RunnerFacts, pods, cluster_id: str, ledger: Ledger,
            feed) -> List[Row]:
    if pods is None:
        return _gap(_IMG, cluster_id, "the pod list was not read, so the running images are "
                    "unknown", ledger)
    if facts.cluster is None and not facts.images:
        return _gap(_IMG, cluster_id, facts.cluster_gap or "no runner report", ledger)
    if facts.cluster is not None and not facts.node_scan:
        return _not_established(_IMG, "running images are read by the node scan, which is "
                                f"not enabled (nodeScan.enabled in {k8s_runner.RUNNER_CHART})",
                                ledger)
    images, nodigest = running_images(pods)
    vouched = {n for n, v in facts.nodes.items() if v.report is not None}
    rows: List[Row] = []
    for ref in sorted(images):
        digest = "sha256:" + ref.rsplit("@sha256:", 1)[1]
        who = images[ref]
        users = f"(run by {', '.join(who[:3])}{' and %d more' % (len(who) - 3) if len(who) > 3 else ''})"
        report = facts.image(digest)
        if report is None:
            rows += _gap(_IMG, ref, f"{ref}: {_image_reason(facts, digest)}", ledger)
            continue
        if report.facts.get("node") not in vouched:
            rows += _gap(_IMG, ref, f"{ref}: read by node {report.facts.get('node') or '?'}, "
                         f"whose own report is not current and corroborated", ledger)
            continue
        if report.facts.get("state") != "scanned":
            rows += _gap(_IMG, ref, f"{ref}: its content could not be read "
                         f"({report.facts.get('reason') or 'no reason given'})", ledger)
            continue
        rows += _vuln_rows(_IMG, ref, "the image", report.facts.get("components") or {},
                           report.facts.get("os"), feed, ledger, extra=users)
    if nodigest:
        shown = ", ".join(nodigest[:5]) + (f" and {len(nodigest) - 5} more" if len(nodigest) > 5
                                           else "")
        rows += _gap(_IMG, cluster_id, f"{len(nodigest)} running container(s) have no "
                     f"repository digest, so they cannot be joined to what a node read: "
                     f"{shown}", ledger)
    if not rows:
        rows = [("INFO", cid, cluster_id, "No running container reports an image") for cid in _IMG]
    return rows


# ── TLS ──────────────────────────────────────────────────────────────────────
def _svc_id(uid: str, label: str) -> str:
    ns, _, name = label.partition("/")
    return f"k8s:{uid}:{ns or '_'}:Service:{name.split(':')[0]}"


def _tls_rows(t: Mapping, uid: str, now: int, domain: str) -> List[Row]:
    res = _svc_id(uid, t["service"])
    where = f"{t['service']}:{t['port']}"
    ns = t["service"].split("/", 1)[0]
    rows: List[Row] = []
    if t["state"] == "plaintext_http":
        # Only Kubernetes' own namespaces are exempt: any "kube-*" name was, so an
        # operator's kube-monitoring passed (review 2026-11-22 follow-up, RF-5; K-2).
        from engine import k8s_core
        status = "INFO" if k8s_core.is_system_namespace(ns) else "FAIL"
        rows.append((status, "K8S-TLS-06", res, f"{where} answers plaintext HTTP"
                     + (" (a system namespace: reported, not judged)" if status == "INFO" else "")))
        return rows
    if t["state"] != "tls":
        rows.append(("INFO", "K8S-TLS-06", res, f"{where} completed no TLS handshake and did "
                     f"not answer HTTP (another protocol)"))
        return rows
    rows.append(("PASS", "K8S-TLS-06", res, f"{where} speaks TLS ({t.get('version')})"))
    cert = t.get("cert")
    if not cert:
        for cid in ("K8S-TLS-01", "K8S-TLS-02", "K8S-TLS-05", "K8S-TLS-07"):
            rows.append(("INFO", cid, res, f"NOT EVALUATED — {where}: the certificate could "
                         f"not be parsed"))
    else:
        exp = cert.get("not_after")
        who = f"issued to {cert.get('subject_cn') or '?'} by {cert.get('issuer_cn') or '?'}" + (
            ", self-issued" if cert.get("self_issued") else "")
        if exp is None:
            rows.append(("INFO", "K8S-TLS-01", res, f"NOT EVALUATED — {where}: no expiry read"))
        elif exp < now:
            rows.append(("FAIL", "K8S-TLS-01", res, f"{where}: the certificate ({who}) expired "
                         f"{(now - exp) // 86400} day(s) ago"))
        else:
            rows.append(("PASS", "K8S-TLS-01", res, f"{where}: the certificate is valid"))
            days = (exp - now) // 86400
            rows.append(("FAIL" if days < k8s_probe.EXPIRY_WARN_DAYS else "PASS", "K8S-TLS-02",
                         res, f"{where}: the certificate ({who}) expires in {days} day(s)"))
        svc = t["service"].partition("/")[2]
        ok = k8s_probe.names_service(cert, svc, ns, t.get("address") or "", domain)
        sans = ", ".join((cert.get("san_dns") or [])[:4]) or cert.get("subject_cn") or "nothing"
        rows.append(("PASS" if ok else "FAIL", "K8S-TLS-05", res,
                     f"{where}: the certificate names {sans}"
                     + ("" if ok else f", not {svc}.{ns}.svc")))
        weak = []
        if cert.get("signature") in k8s_probe.WEAK_SIGNATURES:
            weak.append(f"signed with {cert['signature']}")
        if cert.get("key") == "RSA" and (cert.get("key_bits") or 0) < 2048:
            weak.append(f"an RSA key of {cert.get('key_bits')} bits")
        rows.append(("FAIL" if weak else "PASS", "K8S-TLS-07", res,
                     f"{where}: the certificate is {' and '.join(weak)}" if weak else
                     f"{where}: {cert.get('signature')}, {cert.get('key')} "
                     f"{cert.get('key_bits') or ''}".rstrip()))
    legacy = t.get("legacy") or {}
    accepted = [v for v in k8s_probe.LEGACY_VERSIONS if legacy.get(v) == k8s_probe.ACCEPTED]
    untested = [v for v in k8s_probe.LEGACY_VERSIONS if legacy.get(v) != k8s_probe.REFUSED
                and v not in accepted]
    if accepted:
        rows.append(("FAIL", "K8S-TLS-03", res, f"{where} accepts {', '.join(accepted)}"))
    elif untested:
        rows.append(("WARN", "K8S-TLS-03", res, f"{where}: refused nothing older than TLS 1.2 "
                     f"that could be tried; {', '.join(untested)} not established (the "
                     f"runner's TLS library could not offer it)"))
    else:
        rows.append(("PASS", "K8S-TLS-03", res, f"{where} refuses TLS 1.0 and 1.1"))
    weak = t.get("weak") or {}
    took = [k8s_probe.WEAK_SUITES[k][1] for k in k8s_probe.WEAK_SUITES
            if weak.get(k) == k8s_probe.ACCEPTED]
    untried = [k8s_probe.WEAK_SUITES[k][1] for k in k8s_probe.WEAK_SUITES
               if weak.get(k) not in (k8s_probe.ACCEPTED, k8s_probe.REFUSED)]
    if took:
        rows.append(("FAIL", "K8S-TLS-04", res, f"{where} accepts {'; '.join(took)}"))
    elif untried:
        rows.append(("WARN", "K8S-TLS-04", res, f"{where}: refused every weak suite tried; "
                     f"not established for {'; '.join(untried)}"))
    else:
        rows.append(("PASS", "K8S-TLS-04", res, f"{where} refuses every weak suite family"))
    return rows


def _tls(facts: k8s_runner.RunnerFacts, uid: str, cluster_id: str, ledger: Ledger
         ) -> List[Row]:
    if facts.cluster is None:
        return _gap(_TLS, cluster_id, facts.cluster_gap, ledger)
    tls = facts.tls
    if tls.get("state") == "off":
        return _not_established(_TLS, "TLS probing is switched off in the runner "
                                "(tls.enabled)", ledger)
    if tls.get("state") not in ("read", "partial"):
        return _gap(_TLS, cluster_id, f"the runner did not probe Services "
                    f"({tls.get('reason') or 'no reason given'})", ledger)
    rows: List[Row] = []
    domain = facts.cluster.facts.get("cluster_domain") or "cluster.local"
    for t in tls.get("targets") or []:
        if t["state"] in ("closed", "no_answer", "error", "not_probed"):
            why = f"{t['service']}:{t['port']} {t['state'].replace('_', ' ')}" + (
                f" ({t['reason']})" if t.get("reason") else "")
            for cid in _TLS:
                ledger.note(cid, why)
            rows.append(("INFO", "K8S-TLS-01", _svc_id(uid, t["service"]), f"NOT EVALUATED — {why}"))
            continue
        rows += _tls_rows(t, uid, facts.now, domain)
    if tls.get("targets_truncated"):
        for cid in _TLS:
            ledger.note(cid, f"the runner probed {len(tls.get('targets') or [])} of "
                             f"{tls.get('targets_total')} Service ports")
    skipped = tls.get("skipped") or []
    if skipped:
        sample = "; ".join(f"{s['service']} ({s['reason']})" for s in skipped[:3])
        rows += [("INFO", cid, cluster_id, f"Not probed by design: {len(skipped)} Service(s) "
                  f"whose address would leave the cluster or that have nothing to reach, "
                  f"e.g. {sample}") for cid in _TLS]
    seen = {r[1] for r in rows}
    rows += [("INFO", cid, cluster_id, "No in-cluster Service answered with this to judge")
             for cid in _TLS if cid not in seen]
    return rows


# ── AI inference servers ─────────────────────────────────────────────────────
def _declared(server: Mapping, namespaces: Optional[Sequence[Mapping]]) -> bool:
    if server.get("declared"):
        return True
    for n in namespaces or ():
        meta = n.get("metadata") or {}
        if meta.get("name") == server.get("namespace"):
            return str((meta.get("labels") or {}).get(k8s_probe.AI_DECLARED_LABEL, "")
                       ).lower() == "true"
    return False


def _ai(facts: k8s_runner.RunnerFacts, uid: str, cluster_id: str, namespaces,
        ledger: Ledger) -> List[Row]:
    if facts.cluster is None:
        return _gap(_AI, cluster_id, facts.cluster_gap, ledger)
    ai = facts.ai
    if ai.get("state") == "off":
        return _not_established(_AI, "AI server discovery is switched off in the runner "
                                "(ai.enabled)", ledger)
    if ai.get("state") not in ("read", "partial"):
        return _gap(_AI, cluster_id, f"the runner did not look for AI servers "
                    f"({ai.get('reason') or 'no reason given'})", ledger)
    if ai.get("servers_truncated"):
        for cid in _AI:
            ledger.note(cid, f"the runner reported {len(ai.get('servers') or [])} of "
                             f"{ai.get('servers_total')} AI servers")
    rows: List[Row] = []
    for s in ai.get("servers") or []:
        res = f"k8s:{uid}:{s['namespace']}:Pod:{s['pod']}"
        label = k8s_probe.AI_KINDS[s["kind"]].label
        what = (f"{label}{' ' + s['version'] if s.get('version') else ''} in "
                f"{s['namespace']}/{s['pod']}" + (f" ({s['owner']})" if s.get("owner") else "")
                + ("" if s.get("confirmed") else " [recognised by its image or command; its "
                   "version endpoint did not confirm it]"))
        rows.append(("PASS" if _declared(s, namespaces) else "FAIL", "K8S-SHAI-01", res,
                     f"{what} is declared" if _declared(s, namespaces) else
                     f"{what} runs and is not declared"))
        un = s.get("unauthenticated")
        where = s.get("service") or f"{s.get('address')}:{s.get('port')}"
        if un is True and not s.get("same_namespace"):
            rows.append(("FAIL", "K8S-SHAI-02", res, f"{what} answered its model listing "
                         f"without a credential at {where}, from the runner's namespace"))
        elif un is True:
            rows.append(("WARN", "K8S-SHAI-02", res, f"{what} answered without a credential, "
                         f"but from its own namespace: reach from another is not established"))
        elif un is False:
            rows.append(("PASS", "K8S-SHAI-02", res, f"{what} refused the listing without a "
                         f"credential (HTTP {s.get('list_status')})"))
        else:
            why = f"{what}: {s.get('reason') or 'it did not answer the probe'}"
            ledger.note("K8S-SHAI-02", why)
            rows.append(("INFO", "K8S-SHAI-02", res, f"NOT EVALUATED — {why}"))
    if not rows:
        # Recognition is by image and command, so finding none is not proof there is none:
        # a server under another image name goes unrecognised. INFO, never PASS.
        names = ", ".join(s.label for s in k8s_probe.AI_SERVERS)
        rows = [("INFO", cid, cluster_id, f"No running pod is a recognised inference server "
                 f"({names}); one under another image or command is not recognised")
                for cid in _AI]
    return rows


def evaluate(col, cluster, facts: Optional[k8s_runner.RunnerFacts], *,
             vuln_bundle=None) -> Tuple[List[Row], Dict[str, str], List[str]]:
    """PURE. ``(rows, gaps, caveats)``: every runner check's rows over the cluster's runner
    facts, the coverage gaps (check id -> why) for the scan's ledger, and the caveats naming
    the checks not run because a part was not deployed or is switched off. ``facts`` None or
    ``unread``: no runner has reported, so no runner check runs, there are no gaps, and one
    caveat says so (as with no audit feed, nothing was attempted)."""
    uid = cluster.uid
    cluster_id = f"k8s:{uid}:_:Cluster:{uid}"
    if facts is None or facts.state == "unread":
        why = (f"no in-cluster runner has reported for this cluster "
               f"({k8s_runner.RUNNER_CHART}); node, image, TLS and AI facts need one")
        ledger = Ledger()
        _not_established(DEFS, why, ledger)
        return [], {}, ledger.caveats
    ledger = Ledger()
    feed = _feed(vuln_bundle)
    if facts.cluster is not None:
        facts = dataclasses.replace(facts, nodes=corroborate(facts, col.get("pods")))
    rows = _nodes(facts, uid, cluster_id, ledger, feed)
    rows += _images(facts, col.get("pods"), cluster_id, ledger, feed)
    rows += _tls(facts, uid, cluster_id, ledger)
    rows += _ai(facts, uid, cluster_id, col.get("namespaces"), ledger)
    answered = {r[1] for r in rows} | ledger.skipped
    rows += [("INFO", cid, cluster_id, "Nothing to judge") for cid in DEFS if cid not in answered]
    return rows, ledger.as_dict(), ledger.caveats
