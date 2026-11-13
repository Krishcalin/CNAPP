"""What the in-cluster runner may connect to, and how it reads what answers (AccuKnox
parity P2.4 / P5.7): engine/k8s_probe.

THE RUNNER OPENS CONNECTIONS TO THE CUSTOMER'S OWN SERVICES. Pinned here:
* a Service is probed only when every endpoint behind it is a pod or node the API lists;
  an ExternalName, a hand-written endpoint outside the cluster, and loopback, link-local
  and metadata addresses are refused before any packet;
* a certificate is reduced to validity, names, issuer and key, and the name check follows
  RFC 6125 (the CN only without a SAN);
* an inference server is recognised by image or command, and reached through the Service
  that selects it, else its own pod IP.
"""
import datetime
import ipaddress
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from engine import k8s_probe as P                                       # noqa: E402


def pod(name, ns, ip, *, image="nginx", ports=(), labels=None, phase="Running", command=()):
    return {"metadata": {"name": name, "namespace": ns, "labels": labels or {},
                         "ownerReferences": [{"kind": "ReplicaSet", "name": f"{name}-rs"}]},
            "spec": {"containers": [{"name": "c", "image": image, "command": list(command),
                                     "ports": [{"containerPort": p} for p in ports]}]},
            "status": {"phase": phase, "podIP": ip, "podIPs": [{"ip": ip}]}}


def node(name, ip):
    return {"metadata": {"name": name},
            "status": {"addresses": [{"type": "InternalIP", "address": ip},
                                     {"type": "ExternalIP", "address": "203.0.113.9"}]}}


def svc(name, ns, cluster_ip, ports, *, type_="ClusterIP"):
    return {"metadata": {"name": name, "namespace": ns},
            "spec": {"type": type_, "clusterIP": cluster_ip,
                     "ports": [{"name": n, "port": p, "protocol": "TCP"} for n, p in ports]}}


def slice_(svc_name, ns, addrs, ports, *, target_pods=()):
    eps = [{"addresses": [a], "conditions": {"ready": True},
            **({"targetRef": {"kind": "Pod", "name": target_pods[i]}} if target_pods else {})}
           for i, a in enumerate(addrs)]
    return {"metadata": {"namespace": ns, "labels": {"kubernetes.io/service-name": svc_name}},
            "endpoints": eps, "ports": [{"name": n, "port": p} for n, p in ports]}


PODS = [pod("web-1", "app", "10.244.1.5"), pod("api-1", "app", "10.244.1.6")]
NODES = [node("n1", "10.0.0.11")]


def test_a_service_whose_endpoints_are_the_clusters_own_is_probed_at_its_cluster_ip():
    t, skipped = P.tls_targets([svc("web", "app", "10.96.0.20", [("https", 443)])],
                               [slice_("web", "app", ["10.244.1.5"], [("https", 8443)])],
                               PODS, NODES)
    assert skipped == []
    assert [(x.address, x.port, x.via, x.sni) for x in t] == [
        ("10.96.0.20", 443, "cluster-ip", "web.app.svc")]


def test_a_service_that_would_leave_the_cluster_is_refused_before_any_packet():
    services = [svc("ext", "app", "", [], type_="ExternalName"),
                svc("db", "app", "10.96.0.30", [("pg", 5432)])]
    # a selector-less Service with a hand-written endpoint: the ClusterIP forwards out
    slices = [slice_("db", "app", ["198.51.100.7"], [("pg", 5432)])]
    t, skipped = P.tls_targets(services, slices, PODS, NODES)
    assert t == []
    reasons = {s["service"]: s["reason"] for s in skipped}
    assert "ExternalName" in reasons["app/ext"]
    assert "198.51.100.7" in reasons["app/db"] and "leave the cluster" in reasons["app/db"]


def test_a_node_external_ip_is_not_an_in_cluster_address():
    t, skipped = P.tls_targets([svc("x", "app", "10.96.0.31", [("h", 443)])],
                               [slice_("x", "app", ["203.0.113.9"], [("h", 443)])], PODS, NODES)
    assert t == [] and "203.0.113.9" in skipped[0]["reason"]


@pytest.mark.parametrize("ip", ["127.0.0.1", "169.254.169.254", "::1", "fd00:ec2::254",
                                "100.100.100.200", "0.0.0.0", "224.0.0.1", "::ffff:127.0.0.1"])
def test_no_cluster_ip_is_trusted_into_a_forbidden_address(ip):
    # the API says the endpoint is a pod, but the ClusterIP itself is no cluster's address
    t, skipped = P.tls_targets([svc("x", "app", ip, [("h", 443)])],
                               [slice_("x", "app", ["10.244.1.5"], [("h", 443)])], PODS, NODES)
    assert t == [] and skipped
    assert P.address_problem(ip)


def test_a_headless_service_is_probed_at_one_ready_pod_on_its_target_port():
    t, _ = P.tls_targets([svc("h", "app", "None", [("grpc", 9000)])],
                         [slice_("h", "app", ["10.244.1.6"], [("grpc", 9443)])], PODS, NODES)
    assert [(x.address, x.port, x.via) for x in t] == [("10.244.1.6", 9443, "endpoint")]


def test_a_name_is_never_a_probe_target():
    assert "not an IP" in P.address_problem("kubernetes.default.svc")


# ── certificates ─────────────────────────────────────────────────────────────
def _cert(*, cn="web.app.svc", sans=("web.app.svc",), ips=(), days=30, rsa_bits=None,
          self_signed=True):
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID
    now = datetime.datetime.now(datetime.timezone.utc)
    key = rsa.generate_private_key(65537, rsa_bits) if rsa_bits else ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = name if self_signed else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cluster CA")])
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=days)))
    alt = [x509.DNSName(s) for s in sans] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    if alt:
        b = b.add_extension(x509.SubjectAlternativeName(alt), critical=False)
    cert = b.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER), cert


def test_a_certificate_is_reduced_to_the_facts_the_checks_read():
    der, cert = _cert(sans=("web.app.svc", "*.app.svc"), ips=("10.96.0.20",), days=10,
                      self_signed=False)
    f = P.certificate_facts(der)
    assert f["subject_cn"] == "web.app.svc" and f["issuer_cn"] == "cluster CA"
    assert f["self_issued"] is False
    assert f["san_dns"] == ["web.app.svc", "*.app.svc"] and f["san_ip"] == ["10.96.0.20"]
    assert f["not_after"] == int(cert.not_valid_after_utc.timestamp())
    assert (f["key"], f["key_bits"], f["signature"]) == ("P-256", 256, "ecdsaWithSHA256")
    assert f["san_total"] == 3 and f["san_truncated"] is False


def test_rsa_key_size_and_the_signature_algorithm_are_read():
    # The cryptography build here refuses to SIGN with SHA-1, so a weak signature is
    # exercised through the checks' facts (test_k8s_runner_checks); its OID is in the table.
    der, _ = _cert(rsa_bits=1024)
    f = P.certificate_facts(der)
    assert (f["key"], f["key_bits"], f["signature"]) == ("RSA", 1024, "sha256WithRSA")
    assert f["self_issued"] is True
    assert P._SIG_ALGS["1.2.840.113549.1.1.5"] in P.WEAK_SIGNATURES


def test_garbage_is_not_a_certificate():
    assert P.certificate_facts(b"\x30\x82\xff\xff") is None
    assert P.certificate_facts(b"") is None


def test_the_service_name_check_follows_rfc_6125():
    der, _ = _cert(sans=("*.app.svc",))
    f = P.certificate_facts(der)
    assert P.names_service(f, "web", "app", "10.96.0.20")
    assert not P.names_service(f, "web", "other", "10.96.0.20")
    der, _ = _cert(cn="web.app.svc", sans=())          # no SAN: the CN counts
    assert P.names_service(P.certificate_facts(der), "web", "app", "")
    der, _ = _cert(cn="web.app.svc", sans=("elsewhere.example",))   # a SAN: the CN does not
    assert not P.names_service(P.certificate_facts(der), "web", "app", "")
    der, _ = _cert(sans=(), ips=("10.96.0.20",), cn="x")
    assert P.names_service(P.certificate_facts(der), "web", "app", "10.96.0.20")
    der, _ = _cert(sans=("web.app.svc.corp.local",))
    assert P.names_service(P.certificate_facts(der), "web", "app", "", "corp.local")
    assert not P.names_service(P.certificate_facts(der), "web", "app", "", "cluster.local")


# ── AI inference servers ─────────────────────────────────────────────────────
@pytest.mark.parametrize("image, command, kind", [
    ("docker.io/ollama/ollama:0.3.6", (), "ollama"),
    ("ollama/ollama@sha256:" + "a" * 64, (), "ollama"),
    ("vllm/vllm-openai:v0.6.3", (), "vllm"),
    ("python:3.11", ("python", "-m", "vllm.entrypoints.openai.api_server"), "vllm"),
    ("nvcr.io/nvidia/tritonserver:24.08-py3", (), "triton"),
    ("ghcr.io/huggingface/text-generation-inference:2.3", (), "tgi"),
    ("localai/localai:latest-aio-cpu", (), "localai"),
    ("ghcr.io/ggml-org/llama.cpp:server", (), "llamacpp"),
    ("nginx:1.27", (), None),
    ("registry.example/ollama-proxy-docs:1", (), None),
])
def test_an_inference_server_is_recognised_by_image_or_command(image, command, kind):
    s = P.match_ai(image, command)
    assert (s.kind if s else None) == kind


def test_an_inference_server_is_reached_through_its_service_else_its_pod():
    ollama = pod("ollama-0", "ai", "10.244.2.9", image="ollama/ollama:0.3.6", ports=(11434,))
    vllm = pod("vllm-0", "ml", "10.244.2.10", image="vllm/vllm-openai:v0.6",
               labels={P.AI_DECLARED_LABEL: "true"})
    cands = P.ai_candidates(
        [ollama, vllm, pod("web-1", "app", "10.244.1.5")],
        [svc("ollama", "ai", "10.96.5.5", [("http", 80)])],
        [slice_("ollama", "ai", ["10.244.2.9"], [("http", 11434)], target_pods=["ollama-0"])])
    by = {c["pod"]: c for c in cands}
    assert set(by) == {"ollama-0", "vllm-0"}
    assert by["ollama-0"]["reach"] == [{"address": "10.96.5.5", "port": 80, "via": "service",
                                        "service": "ai/ollama"}]
    assert by["vllm-0"]["reach"] == [{"address": "10.244.2.10", "port": 8000, "via": "pod-ip",
                                      "service": ""}], "no Service: its pod, default port"
    assert by["vllm-0"]["declared"] is True and by["ollama-0"]["declared"] is False
    assert by["ollama-0"]["owner"] == "ReplicaSet/ollama-0-rs"


def test_review_an_ai_service_with_an_endpoint_outside_the_cluster_is_not_used():
    """A ClusterIP load-balances over every endpoint, so a hand-written external endpoint
    beside the server's pod would take the GET out of the cluster: the pod's own IP is used
    instead (the same rule TLS targets follow)."""
    ollama = pod("ollama-0", "ai", "10.244.2.9", image="ollama/ollama", ports=(11434,))
    sl = slice_("ollama", "ai", ["10.244.2.9"], [("http", 11434)], target_pods=["ollama-0"])
    sl["endpoints"].append({"addresses": ["198.51.100.7"], "conditions": {"ready": True}})
    (c,) = P.ai_candidates([ollama], [svc("ollama", "ai", "10.96.5.5", [("http", 80)])], [sl])
    assert c["reach"] == [{"address": "10.244.2.9", "port": 11434, "via": "pod-ip",
                           "service": ""}]


def test_a_pod_that_is_not_running_is_not_a_candidate():
    p = pod("ollama-0", "ai", "10.244.2.9", image="ollama/ollama", phase="Pending")
    assert P.ai_candidates([p], [], []) == []
