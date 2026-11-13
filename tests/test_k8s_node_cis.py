"""The worker-node half of the CIS Kubernetes Benchmark (AccuKnox parity P2.4):
engine/k8s_node_cis, which the in-cluster runner's facts are judged by.

Pinned here:
* every number decided is one the catalogue holds, in section 4, and only the node ones;
* the runner sends the kubelet's config REDUCED to the keys the checks read, and only the
  allowlisted flags, so nothing else in those files leaves the node;
* a flag in the unit beats the config file, an unset key takes the default of the mode the
  kubelet runs in, and a verdict a flag could reverse is a WARN when no unit was read;
* a file not found is INFO (the path list may not hold the distribution's), one that could
  not be stat'ed is NOT EVALUATED, and neither is ever a PASS.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from engine import k8s_cis, k8s_node_cis as N                            # noqa: E402

KUBEADM_UNIT = b"""[Service]
Environment="KUBELET_KUBECONFIG_ARGS=--bootstrap-kubeconfig=/etc/kubernetes/bootstrap-kubelet.conf --kubeconfig=/etc/kubernetes/kubelet.conf"
Environment="KUBELET_CONFIG_ARGS=--config=/var/lib/kubelet/config.yaml"
EnvironmentFile=-/var/lib/kubelet/kubeadm-flags.env
EnvironmentFile=-/etc/default/kubelet
ExecStart=
ExecStart=/usr/bin/kubelet $KUBELET_KUBECONFIG_ARGS $KUBELET_CONFIG_ARGS $KUBELET_KUBEADM_ARGS $KUBELET_EXTRA_ARGS
"""


def _kubelet(config=None, flags=None, *, config_state=N.FOUND, flags_state=N.FOUND):
    return {"config_state": config_state, "config_path": "/var/lib/kubelet/config.yaml",
            "config": config or {}, "flags_state": flags_state, "flags": flags or {}}


def test_every_number_decided_is_a_section_4_number_the_catalogue_holds():
    decided = N.decided()
    assert len(decided) == len(set(decided)) == 24
    assert set(decided) <= set(k8s_cis.recommendations())
    assert all(k8s_cis.where(n) == "node" for n in decided)
    assert {n.rsplit(".", 1)[0] for n in decided} == {"4.1", "4.2"}
    assert "4.3.1" not in decided, "kube-proxy's config is a ConfigMap, not a node file"


def test_the_config_is_reduced_to_the_checked_keys_and_nothing_else():
    data = (b"apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\n"
            b"authentication:\n  anonymous: {enabled: false}\n  webhook: {enabled: true}\n"
            b"  x509: {clientCAFile: /etc/kubernetes/pki/ca.crt}\n"
            b"staticPodPath: /etc/kubernetes/manifests\nreadOnlyPort: 0\n"
            b"tlsCipherSuites: [TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256]\n")
    out = N.parse_kubelet_config(data)
    assert out == {"authentication.anonymous.enabled": False,
                   "authentication.x509.clientCAFile": "/etc/kubernetes/pki/ca.crt",
                   "readOnlyPort": 0,
                   "tlsCipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]}
    assert N.parse_kubelet_config(b'{"readOnlyPort": 10255}') == {"readOnlyPort": 10255}
    with pytest.raises(ValueError):
        N.parse_kubelet_config(b"- a list\n- not a config\n")


def test_the_flags_come_from_the_unit_after_variable_expansion_and_only_the_allowlisted():
    execs, env, files = N.parse_unit([KUBEADM_UNIT])
    assert len(execs) == 1, "an empty ExecStart= resets the list, as systemd does"
    assert files == ["-/var/lib/kubelet/kubeadm-flags.env", "-/etc/default/kubelet"]
    env.update(N.parse_env_file(
        b'KUBELET_KUBEADM_ARGS="--container-runtime-endpoint=unix:///run/c.sock '
        b'--anonymous-auth=true --node-ip=10.0.0.9"\n'))
    flags = N.flags_from_command(execs[0], env)
    assert flags == {"kubeconfig": "/etc/kubernetes/kubelet.conf",
                     "config": "/var/lib/kubelet/config.yaml", "anonymous-auth": "true"}
    assert N.flags_from_command("/usr/bin/kubelet --read-only-port 10255 --seccomp-default",
                                {}) == {"read-only-port": "10255", "seccomp-default": "true"}


def test_a_flag_wins_over_the_config_file():
    k = _kubelet({"authentication.anonymous.enabled": False}, {"anonymous-auth": "true"})
    status, msg = N.evaluate_kubelet("4.2.1", k)
    assert status == "FAIL" and "--anonymous-auth" in msg


def test_an_unset_key_takes_the_default_of_the_mode_the_kubelet_runs_in():
    # with a config file, readOnlyPort defaults to 0 and authorization to Webhook
    assert N.evaluate_kubelet("4.2.4", _kubelet())[0] == "PASS"
    assert N.evaluate_kubelet("4.2.2", _kubelet())[0] == "PASS"
    # flags alone (no config file): the historical defaults, 10255 and AlwaysAllow
    flags_only = _kubelet(config_state=N.ABSENT)
    assert N.evaluate_kubelet("4.2.4", flags_only)[0] == "FAIL"
    assert N.evaluate_kubelet("4.2.2", flags_only)[0] == "FAIL"
    # anonymous authentication is on by default in both
    assert N.evaluate_kubelet("4.2.1", _kubelet())[0] == "FAIL"


def test_without_the_unit_a_verdict_a_flag_could_reverse_is_a_warn_that_says_so():
    k = _kubelet({"authentication.anonymous.enabled": False}, flags_state=N.ABSENT)
    status, msg = N.evaluate_kubelet("4.2.1", k)
    assert status == "WARN" and "--anonymous-auth would override it" in msg
    assert N.evaluate_kubelet("4.2.7", k)[0] == "INFO", "--hostname-override is a flag only"


def test_an_unreadable_config_is_not_evaluated_never_a_default():
    k = _kubelet(config_state=N.UNREADABLE, flags_state=N.FOUND)
    for number in ("4.2.1", "4.2.4", "4.2.12", "4.2.9"):
        status, msg = N.evaluate_kubelet(number, k)
        assert status == "INFO" and msg.startswith("NOT EVALUATED"), number
    # a flag that sets the key still decides it
    k["flags"] = {"anonymous-auth": "false"}
    assert N.evaluate_kubelet("4.2.1", k)[0] == "PASS"


@pytest.mark.parametrize("number, config, status", [
    ("4.2.3", {"authentication.x509.clientCAFile": "/etc/kubernetes/pki/ca.crt"}, "PASS"),
    ("4.2.3", {}, "FAIL"),
    ("4.2.5", {"streamingConnectionIdleTimeout": "0s"}, "FAIL"),
    ("4.2.5", {"streamingConnectionIdleTimeout": "0h0m0s"}, "FAIL"),
    ("4.2.5", {"streamingConnectionIdleTimeout": "5m0s"}, "PASS"),
    ("4.2.6", {"makeIPTablesUtilChains": False}, "FAIL"),
    ("4.2.8", {"eventRecordQPS": -1}, "FAIL"),
    ("4.2.8", {"eventRecordQPS": 5}, "PASS"),
    ("4.2.9", {"tlsCertFile": "/c", "tlsPrivateKeyFile": "/k"}, "PASS"),
    ("4.2.9", {"serverTLSBootstrap": True}, "PASS"),
    ("4.2.9", {}, "FAIL"),
    ("4.2.10", {"rotateCertificates": False}, "FAIL"),
    ("4.2.10", {}, "PASS"),
    ("4.2.11", {"featureGates.RotateKubeletServerCertificate": False}, "FAIL"),
    ("4.2.12", {}, "FAIL"),
    ("4.2.12", {"tlsCipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                                    "TLS_RSA_WITH_AES_128_CBC_SHA"]}, "FAIL"),
    ("4.2.12", {"tlsCipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]}, "PASS"),
    ("4.2.13", {"podPidsLimit": -1}, "FAIL"),
    ("4.2.13", {"podPidsLimit": 4096}, "PASS"),
    ("4.2.14", {"seccompDefault": True}, "PASS"),
    ("4.2.14", {}, "FAIL"),
])
def test_each_kubelet_rule(number, config, status):
    assert N.evaluate_kubelet(number, _kubelet(config))[0] == status


def test_the_feature_gates_flag_decides_server_rotation():
    k = _kubelet({}, {"feature-gates": "Foo=true,RotateKubeletServerCertificate=false"})
    assert N.evaluate_kubelet("4.2.11", k)[0] == "FAIL"
    k = _kubelet({}, {"feature-gates": "Foo=true"})
    assert N.evaluate_kubelet("4.2.11", k)[0] == "PASS", "a gate it does not name is unset"


@pytest.mark.parametrize("number, fact, status", [
    ("4.1.5", {"state": "found", "path": "/etc/kubernetes/kubelet.conf", "mode": 0o600,
               "uid": 0, "gid": 0}, "PASS"),
    ("4.1.5", {"state": "found", "path": "/etc/kubernetes/kubelet.conf", "mode": 0o644,
               "uid": 0, "gid": 0}, "FAIL"),
    ("4.1.5", {"state": "found", "path": "/x", "mode": 0o4600, "uid": 0, "gid": 0}, "FAIL"),
    ("4.1.7", {"state": "found", "path": "/etc/kubernetes/pki/ca.crt", "mode": 0o644,
               "uid": 0, "gid": 0}, "PASS"),
    ("4.1.6", {"state": "found", "path": "/x", "mode": 0o600, "uid": 1000, "gid": 0}, "FAIL"),
    ("4.1.6", {"state": "found", "path": "/x", "mode": 0o600, "uid": 0, "gid": 0}, "PASS"),
    ("4.1.3", {"state": "absent"}, "INFO"),
    ("4.1.9", {"state": "unreadable", "reason": "/var/lib/kubelet: permission denied"}, "INFO"),
])
def test_each_file_rule(number, fact, status):
    role = N.FILE_RULES[number][0]
    got, msg = N.evaluate_file(number, {role: fact})
    assert got == status
    if fact["state"] == "unreadable":
        assert msg.startswith("NOT EVALUATED") and "permission denied" in msg
    if fact["state"] == "absent":
        assert not msg.startswith("NOT EVALUATED") and "not found" in msg
