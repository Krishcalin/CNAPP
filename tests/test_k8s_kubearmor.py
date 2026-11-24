"""Audit-mode KubeArmor policies proposed from proven in-cluster attack paths (P3.6, slice 1).

What is held here:

* every proposed policy validates against KubeArmor's OWN CRD schema, vendored under
  tests/fixtures/kubearmor/ (read from the project, not from memory);
* ``action: Audit`` is written at the policy, the section and the rule -- KubeArmor's
  specification says the action defaults to Block when it is left out;
* the selector drops the per-revision labels controllers add, and the proposal lists
  every pod it matches today, including pods that are not on the path;
* a pod with nothing to select it by gets no policy and a reason;
* the proposals ride on the cluster scan into the hub, and an AWS scan serialises
  exactly as before.
"""
from __future__ import annotations

import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_k8s as F                                                    # noqa: E402
from engine import k8s_checks as K, k8s_kubearmor as KA, k8s_source as S  # noqa: E402

yaml = pytest.importorskip("yaml")

CRD = os.path.join(HERE, "fixtures", "kubearmor", "KubeArmorPolicy.yaml")
ISSUER = "https://oidc.example.invalid/cluster"


def _crd():
    with open(CRD, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    (ver,) = doc["spec"]["versions"]
    return doc, ver


def _check(value, schema, where, errors):
    """The parts of OpenAPI v3 the KubeArmorPolicy CRD uses: type, properties, required,
    items, maxItems, enum, pattern, maxLength, minimum, maximum, additionalProperties.
    An unknown field is an error here (the API server would prune it silently, which is
    worse: a typo'd rule would vanish)."""
    t = schema.get("type")
    if t == "object":
        if not isinstance(value, dict):
            errors.append(f"{where}: not an object")
            return
        props = schema.get("properties")
        for req in schema.get("required", ()):
            if req not in value:
                errors.append(f"{where}: missing required {req}")
        for k, v in value.items():
            if props is not None and k in props:
                _check(v, props[k], f"{where}.{k}", errors)
            elif isinstance(schema.get("additionalProperties"), dict):
                _check(v, schema["additionalProperties"], f"{where}.{k}", errors)
            elif props is not None:
                errors.append(f"{where}: unknown field {k}")
    elif t == "array":
        if not isinstance(value, list):
            errors.append(f"{where}: not an array")
            return
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            errors.append(f"{where}: more than {schema['maxItems']} items")
        for i, v in enumerate(value):
            _check(v, schema.get("items", {}), f"{where}[{i}]", errors)
    elif t == "string":
        if not isinstance(value, str):
            errors.append(f"{where}: not a string")
            return
        if "enum" in schema and value not in schema["enum"]:
            errors.append(f"{where}: {value!r} not in {schema['enum']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{where}: longer than {schema['maxLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{where}: {value!r} does not match {schema['pattern']}")
    elif t == "integer":
        if not isinstance(value, int) or isinstance(value, bool):
            errors.append(f"{where}: not an integer")
            return
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{where}: below {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{where}: above {schema['maximum']}")
    elif t == "boolean" and not isinstance(value, bool):
        errors.append(f"{where}: not a boolean")


def validate(policy) -> list:
    doc, ver = _crd()
    errors = []
    assert policy["apiVersion"] == f"{doc['spec']['group']}/{ver['name']}"
    assert policy["kind"] == doc["spec"]["names"]["kind"]
    assert doc["spec"]["scope"] == "Namespaced" and policy["metadata"]["namespace"]
    name = policy["metadata"]["name"]
    if not re.fullmatch(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?", name) or len(name) > 253:
        errors.append(f"metadata.name {name!r} is not a DNS-1123 name")
    spec_schema = ver["schema"]["openAPIV3Schema"]["properties"]["spec"]
    _check(policy["spec"], spec_schema, "spec", errors)
    return errors


def _scan(objects):
    t = F.FakeApiServer(objects, issuer=ISSUER)
    return K.evaluate(S.collect(t), S.discover(t), issuer=S.read_issuer(t))


def _labelled(name, ns, sa, **labels):
    p = F.pod(name, ns, sa=sa)
    p["metadata"]["labels"] = dict(labels)
    return p


def _estate(*pods):
    """A service account bound straight to cluster-admin, and the pods given."""
    return F.merge(F.builtins(), {
        "namespaces": [F.ns("app")],
        "serviceaccounts": [F.sa("deployer", "app"), F.sa("app", "app")],
        "clusterrolebindings": [F.crb("deployer-admin", "cluster-admin",
                                      F.svc_account("deployer", "app"))],
        "pods": list(pods)})


# ── the vendored schema is the real one ──────────────────────────────────────────
def test_the_vendored_crd_is_kubearmors_policy_crd():
    doc, ver = _crd()
    assert doc["kind"] == "CustomResourceDefinition"
    assert doc["metadata"]["name"] == "kubearmorpolicies.security.kubearmor.com"
    assert doc["spec"]["group"] == "security.kubearmor.com"
    assert ver["name"] == "v1" and ver["served"] and ver["storage"]
    action = ver["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["action"]
    assert action["enum"] == ["Allow", "Audit", "Block"]
    assert KA.API_VERSION == "security.kubearmor.com/v1" and KA.KIND == "KubeArmorPolicy"


def test_the_validator_rejects_what_the_crd_rejects():
    """So a passing validation means something: a wrong action, a directory without
    its trailing slash, a severity off the scale and a typo'd field each fail."""
    good = KA.policy("app", {"app": "web"}, 80, "web-1", "deployer", "pod-id")
    assert validate(good) == []
    bad = KA.policy("app", {"app": "web"}, 80, "web-1", "deployer", "pod-id")
    bad["spec"]["action"] = "audit"
    bad["spec"]["severity"] = 11
    bad["spec"]["file"]["matchDirectories"][0]["dir"] = KA.TOKEN_DIR.rstrip("/")
    bad["spec"]["file"]["matchDirectorys"] = []
    errs = "\n".join(validate(bad))
    for frag in ("spec.action", "spec.severity", ".dir", "unknown field matchDirectorys"):
        assert frag in errs, (frag, errs)


# ── what a proposal is ───────────────────────────────────────────────────────────
def test_a_pod_on_a_proven_path_gets_one_audit_policy_on_its_token():
    sc = _scan(_estate(_labelled("web-7d9f-abcde", "app", "deployer", app="web",
                                 tier="front", **{"pod-template-hash": "7d9f"})))
    (rec,) = sc.runtime_policies
    assert rec["pod"] == f"k8s:{F.UID}:app:Pod:web-7d9f-abcde"
    assert rec["service_account"] == "deployer" and rec["mode"] == "Audit"
    pol = rec["policy"]
    assert validate(pol) == []
    spec = pol["spec"]
    assert spec["selector"]["matchLabels"] == {"app": "web", "tier": "front"}
    (rule,) = spec["file"]["matchDirectories"]
    assert rule["dir"] == "/var/run/secrets/kubernetes.io/serviceaccount/"
    assert rule["recursive"] is True and "readOnly" not in rule
    assert rec["selects"] == ["web-7d9f-abcde"]
    assert "blocks nothing" in rec["note"]


def test_audit_is_written_at_every_level_because_the_default_is_block():
    sc = _scan(_estate(_labelled("web-1", "app", "deployer", app="web")))
    spec = sc.runtime_policies[0]["policy"]["spec"]
    assert spec["action"] == "Audit"
    for section in ("process", "file", "network", "capabilities"):
        if section in spec:
            assert spec[section]["action"] == "Audit", section
            for key, rules in spec[section].items():
                if isinstance(rules, list):
                    assert all(r.get("action") == "Audit" for r in rules), (section, key)
    assert "Block" not in repr(spec) and "Allow" not in repr(spec)


def test_the_selector_shows_every_pod_it_matches_not_just_the_one_on_the_path():
    """Two pods share app=web; only one runs as the admin-bound account. The policy
    selects both, and the proposal says so instead of implying it is pod-precise."""
    sc = _scan(_estate(_labelled("web-1", "app", "deployer", app="web"),
                       _labelled("web-2", "app", "app", app="web"),
                       _labelled("db-1", "app", "app", app="db")))
    (rec,) = sc.runtime_policies
    assert rec["name"] == "web-1" and rec["selects"] == ["web-1", "web-2"]


def test_per_revision_labels_never_enter_the_selector():
    labels = {"app": "web", "pod-template-hash": "x", "statefulset.kubernetes.io/pod-name":
              "web-0", "apps.kubernetes.io/pod-index": "0",
              "batch.kubernetes.io/job-completion-index": "3"}
    assert KA.selector_labels(labels) == {"app": "web"}


@pytest.mark.parametrize("labels", [{}, {"pod-template-hash": "7d9f"}])
def test_a_pod_with_nothing_to_select_it_by_gets_no_policy_and_a_reason(labels):
    sc = _scan(_estate(_labelled("web-1", "app", "deployer", **labels)))
    (rec,) = sc.runtime_policies
    assert rec["policy"] is None and rec["reason"] == KA.NOT_PROPOSED_NO_LABELS


def test_no_path_no_proposal():
    """A pod whose account reaches nothing is not on a path, so nothing is proposed."""
    sc = _scan(_estate(_labelled("web-1", "app", "app", app="web")))
    assert sc.attack_paths == () and sc.runtime_policies == ()


def test_the_token_directory_is_the_one_the_cluster_runner_reads():
    """Kept as a literal (the hub may not import the runner) and held equal here."""
    from engine import cnapp_cluster_runner as R
    assert KA.TOKEN_DIR == R.SA_DIR.rstrip("/") + "/"


def test_severity_follows_the_path_score_inside_the_crds_range():
    assert [KA._severity(s) for s in (0, 1, 10, 11, 55, 99.5, 100, 140)] == \
        [1, 1, 1, 2, 6, 10, 10, 10]


# ── into the hub ─────────────────────────────────────────────────────────────────
def test_the_proposals_ride_the_scan_into_the_hub():
    from hub.cnapp_service import serialize_scanner
    sc = _scan(_estate(_labelled("web-1", "app", "deployer", app="web")))
    out = serialize_scanner(sc)
    assert out["runtime_policies"] == list(sc.runtime_policies)
    assert out["runtime_policies"][0]["policy"]["spec"]["action"] == "Audit"


def test_a_scan_without_proposals_serialises_without_the_key():
    from hub.cnapp_service import serialize_scanner
    sc = _scan(_estate(_labelled("web-1", "app", "app", app="web")))
    assert "runtime_policies" not in serialize_scanner(sc)
