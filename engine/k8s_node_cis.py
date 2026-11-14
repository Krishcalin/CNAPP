#!/usr/bin/env python3
"""k8s_node_cis.py — the worker-node half of the CIS Kubernetes Benchmark (sections 4.1 and
4.2 of edition 2.0, ``engine/k8s_cis``), decided from what the in-cluster runner reads on a
node (AccuKnox parity P2.4).

The Kubernetes API does not show a node's files or its kubelet's flags, so the connector
cannot decide these. The runner (``engine/cnapp_cluster_runner``, a DaemonSet the customer
opts into) reads them from the node through read-only host mounts and reduces them to the
facts below; the hub evaluates the facts here. Nothing here touches a file.

WHAT THE RUNNER SENDS, AND NOTHING MORE
---------------------------------------
* For each file role (the kubelet's service file, its kubeconfig, the client CA, its
  config file, kube-proxy's kubeconfig): the path found, and its mode, owner and group.
  NEVER the content: a kubeconfig holds the node's credential.
* The kubelet config file, reduced to the keys in ``CONFIG_KEYS``.
* The kubelet's flags as its systemd unit and environment files declare them, reduced to
  the flags in ``FLAGS``. The runner does not read the running process's command line:
  that needs the host's PID namespace, which it does not ask for. So a flag passed some
  other way (an embedded kubelet such as k3s's, a different supervisor) is unseen, and
  where no unit was found every verdict a flag could change is a WARN that says so.

NUMBERS. Every recommendation cited is one ``k8s_cis.recommendations()`` holds, and its
meaning is kube-bench's ``cfg/cis-2.0/node.yaml`` (read 2026-11-11). 4.3.1 (kube-proxy's
metrics bind address) is not decided: kube-proxy is configured by a ConfigMap and its pod's
arguments, not by a file on the node the runner reads.

Pure: no I/O. ``parse_kubelet_config`` imports PyYAML lazily for a YAML config file.
"""
from __future__ import annotations

import json
import re
import shlex
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

# ── the files (4.1) ──────────────────────────────────────────────────────────
#: role -> candidate paths, in kube-bench's order (cfg/config.yaml, node.*), plus the
#: /usr/lib spelling of /lib on merged-/usr distributions. The runner stats the path the
#: kubelet's own flags name first (``--kubeconfig``, ``--config``, ``clientCAFile``).
FILE_ROLES: Dict[str, Tuple[str, ...]] = {
    "kubelet_service": (
        "/etc/systemd/system/kubelet.service.d/10-kubeadm.conf",
        "/etc/systemd/system/kubelet.service",
        "/lib/systemd/system/kubelet.service",
        "/usr/lib/systemd/system/kubelet.service",
        "/usr/lib/systemd/system/kubelet.service.d/10-kubeadm.conf",
        "/etc/systemd/system/snap.kubelet.daemon.service",
        "/etc/systemd/system/snap.microk8s.daemon-kubelet.service",
    ),
    "proxy_kubeconfig": (
        "/etc/kubernetes/proxy.conf",
        "/etc/kubernetes/kubelet-kubeconfig",
        "/etc/kubernetes/ssl/kubecfg-kube-proxy.yaml",
        "/var/lib/kube-proxy/kubeconfig",
        "/var/lib/rancher/rke2/agent/kubeproxy.kubeconfig",
        "/var/lib/rancher/k3s/agent/kubeproxy.kubeconfig",
    ),
    "kubelet_kubeconfig": (
        "/etc/kubernetes/kubelet.conf",
        "/etc/kubernetes/kubelet-kubeconfig.conf",
        "/var/lib/kubelet/kubeconfig",
        "/etc/kubernetes/kubelet-kubeconfig",
        "/etc/kubernetes/kubelet/kubeconfig",
        "/etc/kubernetes/kubeconfig-kubelet",
        "/var/lib/rancher/rke2/agent/kubelet.kubeconfig",
        "/var/lib/rancher/k3s/agent/kubelet.kubeconfig",
    ),
    "client_ca": (
        "/etc/kubernetes/pki/ca.crt",
        "/etc/kubernetes/certs/ca.crt",
        "/etc/kubernetes/cert/ca.pem",
        "/var/lib/rancher/rke2/agent/client-ca.crt",
        "/var/lib/rancher/k3s/agent/client-ca.crt",
    ),
    "kubelet_config": (
        "/var/lib/kubelet/config.yaml",
        "/var/lib/kubelet/config.yml",
        "/etc/kubernetes/kubelet-config.yaml",
        "/etc/kubernetes/kubelet/kubelet-config.json",
        "/etc/kubernetes/kubelet/config.json",
        "/home/kubernetes/kubelet-config.yaml",
        "/etc/default/kubeletconfig.json",
    ),
}

#: Systemd drop-in directories whose ``*.conf`` files add to the kubelet's unit.
UNIT_DROPIN_DIRS = ("/etc/systemd/system/kubelet.service.d",
                    "/usr/lib/systemd/system/kubelet.service.d")

#: The outcomes of finding a role's file.
FOUND, ABSENT, UNREADABLE = "found", "absent", "unreadable"

# ── the kubelet (4.2) ────────────────────────────────────────────────────────
#: Config-file keys (dotted paths into a KubeletConfiguration) the checks read. The runner
#: sends these and drops every other key, so nothing else in the file leaves the node.
CONFIG_KEYS = (
    "authentication.anonymous.enabled", "authorization.mode",
    "authentication.x509.clientCAFile", "readOnlyPort", "streamingConnectionIdleTimeout",
    "makeIPTablesUtilChains", "eventRecordQPS", "tlsCertFile", "tlsPrivateKeyFile",
    "rotateCertificates", "serverTLSBootstrap",
    "featureGates.RotateKubeletServerCertificate", "tlsCipherSuites", "podPidsLimit",
    "seccompDefault",
)
#: Flags the checks read, and the config key each overrides (a flag wins over the file).
FLAGS: Dict[str, Optional[str]] = {
    "anonymous-auth": "authentication.anonymous.enabled",
    "authorization-mode": "authorization.mode",
    "client-ca-file": "authentication.x509.clientCAFile",
    "read-only-port": "readOnlyPort",
    "streaming-connection-idle-timeout": "streamingConnectionIdleTimeout",
    "make-iptables-util-chains": "makeIPTablesUtilChains",
    "event-qps": "eventRecordQPS",
    "tls-cert-file": "tlsCertFile",
    "tls-private-key-file": "tlsPrivateKeyFile",
    "rotate-certificates": "rotateCertificates",
    "rotate-server-certificates": "serverTLSBootstrap",
    "tls-cipher-suites": "tlsCipherSuites",
    "pod-max-pids": "podPidsLimit",
    "seccomp-default": "seccompDefault",
    "hostname-override": None,              # a flag only
    "feature-gates": None,                  # parsed for RotateKubeletServerCertificate
    "config": None,                         # where the config file is
    "kubeconfig": None,                     # where the kubelet's kubeconfig is
}
#: config key -> (default when a config file is in use, default with flags alone). The two
#: differ where the v1beta1 KubeletConfiguration hardened a flag's historical default.
DEFAULTS: Dict[str, Tuple[object, object]] = {
    "authentication.anonymous.enabled": (True, True),
    "authorization.mode": ("Webhook", "AlwaysAllow"),
    "authentication.x509.clientCAFile": (None, None),
    "readOnlyPort": (0, 10255),
    "streamingConnectionIdleTimeout": ("4h0m0s", "4h0m0s"),
    "makeIPTablesUtilChains": (True, True),
    "eventRecordQPS": (50, 50),
    "tlsCertFile": (None, None),
    "tlsPrivateKeyFile": (None, None),
    "rotateCertificates": (False, False),
    "serverTLSBootstrap": (False, False),
    "featureGates.RotateKubeletServerCertificate": (True, True),
    "tlsCipherSuites": (None, None),
    "podPidsLimit": (-1, -1),
    "seccompDefault": (False, False),
}
#: The cipher suites 4.2.12 accepts: ECDHE key exchange with an AEAD cipher.
STRONG_CIPHERS = frozenset({
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    # TLS 1.3 suites, which the kubelet lists under the same flag
    "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
})

#: A value longer than this is cut: a flag or a key the checks read is a path or a word.
MAX_VALUE = 512


# ── reduction (the runner) ───────────────────────────────────────────────────
def _dig(doc: Mapping, dotted: str):
    cur: object = doc
    for part in dotted.split("."):
        if not isinstance(cur, Mapping) or part not in cur:
            return None, False
        cur = cur[part]
    return cur, True


def _scalar(v):
    """A config value as the hub may store it: a bool, a number, a short string, or a short
    list of short strings. Anything else is dropped (it is not a value these keys take)."""
    if isinstance(v, bool) or v is None:
        return v
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, str):
        return v[:MAX_VALUE]
    if isinstance(v, (list, tuple)):
        return [str(x)[:MAX_VALUE] for x in v if isinstance(x, (str, int))][:64]
    return None


def reduce_config(doc: Mapping) -> Dict[str, object]:
    """PURE. The keys in ``CONFIG_KEYS`` that the document sets, and only those."""
    out: Dict[str, object] = {}
    if not isinstance(doc, Mapping):
        return out
    for key in CONFIG_KEYS:
        v, present = _dig(doc, key)
        if present:
            out[key] = _scalar(v)
    return out


def parse_kubelet_config(data: bytes) -> Dict[str, object]:
    """PURE. A KubeletConfiguration file (JSON or YAML) reduced to ``CONFIG_KEYS``. Raises
    ValueError when it is neither, or not a mapping."""
    text = data.decode("utf-8", "replace")
    try:
        doc = json.loads(text)
    except ValueError:
        try:
            import yaml
        except ImportError:                     # pragma: no cover - the image ships PyYAML
            raise ValueError("the config file is not JSON and PyYAML is not available")
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as e:
            raise ValueError(f"the config file is not YAML ({type(e).__name__})") from None
    if not isinstance(doc, Mapping):
        raise ValueError("the config file is not a mapping")
    return reduce_config(doc)


_ENV_REF = re.compile(r"\$\{(\w+)\}|\$(\w+)")


def _expand(text: str, env: Mapping[str, str]) -> str:
    return _ENV_REF.sub(lambda m: env.get(m.group(1) or m.group(2), ""), text)


def parse_env_file(data: bytes) -> Dict[str, str]:
    """PURE. ``KEY=value`` lines of a systemd EnvironmentFile (quotes removed)."""
    out: Dict[str, str] = {}
    for raw in data.decode("utf-8", "replace").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")) or "=" not in line:
            continue
        k, _, v = line.partition("=")
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        out[k.strip()] = v
    return out


def parse_unit(texts: Sequence[bytes]) -> Tuple[List[str], Dict[str, str], List[str]]:
    """PURE. A unit and its drop-ins, in order -> (the ExecStart command lines, the inline
    Environment, the EnvironmentFile paths). An empty ``ExecStart=`` resets the list, as
    systemd does."""
    execs: List[str] = []
    env: Dict[str, str] = {}
    env_files: List[str] = []
    for data in texts:
        lines = data.decode("utf-8", "replace").replace("\\\n", " ").splitlines()
        for raw in lines:
            line = raw.strip()
            if line.startswith("ExecStart="):
                cmd = line[len("ExecStart="):].strip()
                if not cmd:
                    execs = []
                else:
                    execs.append(cmd.lstrip("-@+!:"))
            elif line.startswith("Environment="):
                try:
                    parts = shlex.split(line[len("Environment="):])
                except ValueError:
                    continue
                for p in parts:
                    if "=" in p:
                        k, _, v = p.partition("=")
                        env[k] = v
            elif line.startswith("EnvironmentFile="):
                env_files.append(line[len("EnvironmentFile="):].strip())
    return execs, env, env_files


def flags_from_command(cmd: str, env: Mapping[str, str]) -> Dict[str, str]:
    """PURE. The allowlisted kubelet flags in one command line, after the unit's variable
    expansion. ``--flag=value`` and ``--flag value`` both count; a bare boolean flag is
    ``true``. A later occurrence wins, as the kubelet's flag parser does."""
    try:
        argv = shlex.split(_expand(cmd, env))
    except ValueError:
        argv = _expand(cmd, env).split()
    out: Dict[str, str] = {}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--"):
            name, eq, value = a[2:].partition("=")
            if name in FLAGS:
                if eq:
                    out[name] = value[:MAX_VALUE]
                elif i + 1 < len(argv) and not argv[i + 1].startswith("--"):
                    out[name] = argv[i + 1][:MAX_VALUE]
                    i += 1
                else:
                    out[name] = "true"
        i += 1
    return out


def feature_gate(gates: str, name: str) -> Optional[bool]:
    """PURE. One gate from ``--feature-gates=A=true,B=false``; None when it is not named."""
    for part in str(gates or "").split(","):
        k, _, v = part.partition("=")
        if k.strip() == name:
            return v.strip().lower() == "true"
    return None


# ── evaluation (the hub) ─────────────────────────────────────────────────────
def _as_bool(v) -> Optional[bool]:
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip().lower() in ("true", "false"):
        return v.strip().lower() == "true"
    return None


def _as_int(v) -> Optional[int]:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return int(v)
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _zero_duration(v) -> bool:
    """A Go duration (``0``, ``0s``, ``4h0m0s``, ``1.5h``) that is zero: every number in it
    is zero. A value with no number in it is not judged zero."""
    nums = re.findall(r"\d+(?:\.\d+)?", str(v if v is not None else ""))
    return bool(nums) and all(float(n) == 0 for n in nums)


class Kubelet:
    """The kubelet's effective setting for each key, from the reduced facts: a flag the
    unit declares wins over the config file, and an unset key takes the default of the
    mode the kubelet runs in. ``value`` says where a value came from, so a row can name it."""

    def __init__(self, facts: Mapping):
        k = facts or {}
        self.config_state = str(k.get("config_state") or UNREADABLE)
        self.config_path = k.get("config_path") or ""
        self.config: Mapping = k.get("config") if isinstance(k.get("config"), Mapping) else {}
        self.flags_state = str(k.get("flags_state") or UNREADABLE)
        self.flags: Mapping = k.get("flags") if isinstance(k.get("flags"), Mapping) else {}
        self.flags_source = [str(s) for s in (k.get("flags_source") or [])][:16]
        gates = self.flags.get("feature-gates")
        if gates is not None:
            g = feature_gate(gates, "RotateKubeletServerCertificate")
            if g is not None:
                self.flags = dict(self.flags, **{"_gate.RotateKubeletServerCertificate": g})

    @property
    def flags_read(self) -> bool:
        return self.flags_state == FOUND

    def value(self, key: str, flag: Optional[str]) -> Tuple[str, object, str]:
        """``(state, value, source)``: state is ``set`` (a flag or the file sets it),
        ``default`` (nothing sets it; the default applies) or ``unknown`` (the config file
        exists and could not be read, or no file and no unit tell which mode it runs in)."""
        if key == "featureGates.RotateKubeletServerCertificate" and \
                "_gate.RotateKubeletServerCertificate" in self.flags:
            return "set", self.flags["_gate.RotateKubeletServerCertificate"], "--feature-gates"
        if flag and flag in self.flags:
            return "set", self.flags[flag], f"--{flag}"
        if self.config_state == FOUND:
            if key in self.config:
                return "set", self.config[key], self.config_path or "the config file"
            return "default", DEFAULTS.get(key, (None, None))[0], "the config file's default"
        if self.config_state == ABSENT and self.flags_read:
            return "default", DEFAULTS.get(key, (None, None))[1], "the kubelet's flag default"
        return "unknown", None, ""

    def unknown_reason(self) -> str:
        if self.config_state == UNREADABLE:
            return (f"the kubelet config file{(' ' + self.config_path) if self.config_path else ''}"
                    f" could not be read")
        return "neither a kubelet config file nor a kubelet unit was found on the node"


#: A verdict row before it is bound to a node: (status, message).
Verdict = Tuple[str, str]


def _flag_caveat(k: Kubelet, status: str, msg: str, flag: Optional[str]) -> Verdict:
    """A PASS or FAIL decided without the unit's flags is a WARN: a flag could reverse it."""
    if flag is None or k.flags_read or status not in ("PASS", "FAIL"):
        return status, msg
    return "WARN", (f"{msg}, but the kubelet's flags were not read (no systemd unit was "
                    f"found), and --{flag} would override it")


def _rule(key: str, flag: Optional[str], judge, caveat_flag: Optional[str] = None):
    """A 4.2.x rule over one key. ``flag`` is the flag that sets the key; ``caveat_flag``
    the flag named when the flags were not read (the flag itself, unless another one, such
    as --feature-gates, carries the setting)."""
    def evaluate(k: Kubelet) -> Verdict:
        state, value, source = k.value(key, flag)
        if state == "unknown":
            return "INFO", f"NOT EVALUATED — {k.unknown_reason()}"
        status, msg = judge(value, state, source)
        return _flag_caveat(k, status, msg, caveat_flag or flag)
    return evaluate


def _where(state: str, source: str) -> str:
    return f"set in {source}" if state == "set" else f"not set ({source})"


def _anonymous(v, state, source):
    b = _as_bool(v)
    if b is False:
        return "PASS", f"anonymous requests are refused ({_where(state, source)})"
    return "FAIL", f"anonymous requests to the kubelet are allowed ({_where(state, source)})"


def _authz(v, state, source):
    if str(v or "").strip() == "AlwaysAllow":
        return "FAIL", f"the kubelet authorizes every request: AlwaysAllow ({_where(state, source)})"
    return "PASS", f"authorization mode {v} ({_where(state, source)})"


def _client_ca(v, state, source):
    if v:
        return "PASS", f"client certificates are verified against {v}"
    return "FAIL", f"no client CA file, so the kubelet cannot authenticate client certificates ({_where(state, source)})"


def _read_only_port(v, state, source):
    n = _as_int(v)
    if n == 0:
        return "PASS", f"the unauthenticated read-only port is off ({_where(state, source)})"
    return "FAIL", (f"the unauthenticated read-only port is open on {v} "
                    f"({_where(state, source)})")


def _idle_timeout(v, state, source):
    if v is not None and _zero_duration(v):
        return "FAIL", f"streaming connections never time out ({_where(state, source)})"
    return "PASS", f"streaming connections time out after {v} ({_where(state, source)})"


def _iptables(v, state, source):
    if _as_bool(v) is False:
        return "FAIL", f"the kubelet does not manage its iptables chains ({_where(state, source)})"
    return "PASS", f"the kubelet manages its iptables chains ({_where(state, source)})"


def _event_qps(v, state, source):
    n = _as_int(v)
    if n is not None and n < 0:
        return "FAIL", f"eventRecordQPS is negative ({v})"
    return "PASS", f"eventRecordQPS {v} ({_where(state, source)})"


def _rotate(v, state, source):
    if _as_bool(v) is False and state == "set":
        return "FAIL", f"client certificate rotation is switched off ({_where(state, source)})"
    return "PASS", f"client certificate rotation is not switched off ({_where(state, source)})"


def _server_rotation(v, state, source):
    if _as_bool(v) is False:
        return "FAIL", ("the RotateKubeletServerCertificate gate is off "
                        f"({_where(state, source)})")
    return "PASS", f"serving certificate rotation is not switched off ({_where(state, source)})"


def _ciphers(v, state, source):
    if not v:
        return "FAIL", ("no cipher suites are set, so the kubelet offers Go's defaults, "
                        "CBC suites among them")
    suites = [s.strip() for s in (v.split(",") if isinstance(v, str) else v) if str(s).strip()]
    weak = sorted(s for s in suites if s not in STRONG_CIPHERS)
    if weak:
        return "FAIL", f"weak cipher suites are allowed: {', '.join(weak)}"
    return "PASS", f"only ECDHE AEAD cipher suites are allowed ({_where(state, source)})"


def _pids(v, state, source):
    n = _as_int(v)
    if n is not None and n > 0:
        return "PASS", f"each pod is limited to {n} processes ({_where(state, source)})"
    return "FAIL", f"pods have no process limit ({_where(state, source)})"


def _seccomp(v, state, source):
    if _as_bool(v) is True:
        return "PASS", f"RuntimeDefault seccomp applies to every pod ({_where(state, source)})"
    return "FAIL", (f"pods without a seccomp profile run Unconfined "
                    f"({_where(state, source)})")


def _tls_files(k: Kubelet) -> Verdict:
    cert = k.value("tlsCertFile", "tls-cert-file")
    key = k.value("tlsPrivateKeyFile", "tls-private-key-file")
    boot = k.value("serverTLSBootstrap", "rotate-server-certificates")
    if "unknown" in (cert[0], key[0]):
        return "INFO", f"NOT EVALUATED — {k.unknown_reason()}"
    if cert[1] and key[1]:
        return _flag_caveat(k, "PASS", f"the kubelet serves with {cert[1]}", None)
    if _as_bool(boot[1]) is True:
        return _flag_caveat(k, "PASS", "the kubelet's serving certificate is requested from "
                                       "the cluster (serverTLSBootstrap)", None)
    return _flag_caveat(k, "FAIL", "no serving certificate is configured, so the kubelet "
                                   "serves a self-signed one it generates itself",
                        "tls-cert-file")


def _hostname_override(k: Kubelet) -> Verdict:
    if not k.flags_read:
        return "INFO", ("NOT EVALUATED — the kubelet's flags were not read (no systemd unit "
                        "was found), and --hostname-override is a flag only")
    if "hostname-override" in k.flags:
        return "FAIL", f"--hostname-override={k.flags['hostname-override']} is set"
    return "PASS", "--hostname-override is not set"


#: CIS 4.2.x -> how a node's kubelet facts decide it.
KUBELET_RULES = {
    "4.2.1": _rule("authentication.anonymous.enabled", "anonymous-auth", _anonymous),
    "4.2.2": _rule("authorization.mode", "authorization-mode", _authz),
    "4.2.3": _rule("authentication.x509.clientCAFile", "client-ca-file", _client_ca),
    "4.2.4": _rule("readOnlyPort", "read-only-port", _read_only_port),
    "4.2.5": _rule("streamingConnectionIdleTimeout", "streaming-connection-idle-timeout",
                   _idle_timeout),
    "4.2.6": _rule("makeIPTablesUtilChains", "make-iptables-util-chains", _iptables),
    "4.2.7": _hostname_override,
    "4.2.8": _rule("eventRecordQPS", "event-qps", _event_qps),
    "4.2.9": _tls_files,
    "4.2.10": _rule("rotateCertificates", "rotate-certificates", _rotate),
    "4.2.11": _rule("featureGates.RotateKubeletServerCertificate", None, _server_rotation,
                    caveat_flag="feature-gates"),
    "4.2.12": _rule("tlsCipherSuites", "tls-cipher-suites", _ciphers),
    "4.2.13": _rule("podPidsLimit", "pod-max-pids", _pids),
    "4.2.14": _rule("seccompDefault", "seccomp-default", _seccomp),
}


def evaluate_kubelet(number: str, facts: Mapping) -> Verdict:
    return KUBELET_RULES[number](Kubelet(facts))


#: CIS 4.1.x -> (file role, "mode" with its ceiling, or "owner"). "if exists" roles say so.
FILE_RULES: Dict[str, Tuple[str, str, int]] = {
    "4.1.1": ("kubelet_service", "mode", 0o600),
    "4.1.2": ("kubelet_service", "owner", 0),
    "4.1.3": ("proxy_kubeconfig", "mode", 0o600),
    "4.1.4": ("proxy_kubeconfig", "owner", 0),
    "4.1.5": ("kubelet_kubeconfig", "mode", 0o600),
    "4.1.6": ("kubelet_kubeconfig", "owner", 0),
    "4.1.7": ("client_ca", "mode", 0o644),
    "4.1.8": ("client_ca", "owner", 0),
    "4.1.9": ("kubelet_config", "mode", 0o600),
    "4.1.10": ("kubelet_config", "owner", 0),
}
ROLE_LABEL = {
    "kubelet_service": "the kubelet's service file",
    "proxy_kubeconfig": "kube-proxy's kubeconfig",
    "kubelet_kubeconfig": "the kubelet's kubeconfig",
    "client_ca": "the client CA file",
    "kubelet_config": "the kubelet's config file",
}


def evaluate_file(number: str, files: Mapping) -> Verdict:
    """PURE. A 4.1.x verdict from the runner's stat of the role's file. A file that was not
    found at any known path is INFO (not a PASS: the path list may not hold this
    distribution's), and one that could not be stat'ed is NOT EVALUATED."""
    role, what, ceiling = FILE_RULES[number]
    label = ROLE_LABEL[role]
    f = (files or {}).get(role) or {}
    state = f.get("state")
    if state == ABSENT:
        return "INFO", (f"{label[0].upper()}{label[1:]} was not found at any path this "
                        f"benchmark names; nothing to judge on this node")
    if state != FOUND:
        why = str(f.get("reason") or "it was not read")[:200]
        return "INFO", f"NOT EVALUATED — {label}: {why}"
    path = str(f.get("path") or "?")
    if what == "mode":
        mode = _as_int(f.get("mode"))
        if mode is None:
            return "INFO", f"NOT EVALUATED — {label} ({path}) has no mode in the report"
        bits = mode & 0o7777
        if bits & ~ceiling:
            return "FAIL", f"{path} is {bits:04o}, more permissive than {ceiling:04o}"
        return "PASS", f"{path} is {bits:04o}"
    uid, gid = _as_int(f.get("uid")), _as_int(f.get("gid"))
    if uid is None or gid is None:
        return "INFO", f"NOT EVALUATED — {label} ({path}) has no owner in the report"
    if (uid, gid) != (0, 0):
        return "FAIL", f"{path} is owned by {uid}:{gid}, not root:root (0:0)"
    return "PASS", f"{path} is owned by root:root"


def decided() -> List[str]:
    """Every recommendation this module decides, in order."""
    return list(FILE_RULES) + list(KUBELET_RULES)
