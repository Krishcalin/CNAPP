"""The hub's orchestrator probes and the Helm chart's two layouts (AccuKnox parity P10.4).

`deploy/helm/overwatch-hub` (P0.8) ran the hub and its worker in one pod with TCP probes.
P10.4 adds:

* ``/healthz`` and ``/readyz`` on the hosted app: unauthenticated, because a kubelet has
  no session, so they say "ok" / "ready" / "not ready" and nothing else;
* HTTP probes and a startup probe on the hub container, and an HTTP ``helm test``;
* a high-availability layout: hub replicas behind the Service, the worker as its own
  Deployment, a PodDisruptionBudget, and no shared volume, refused without PostgreSQL
  and refused with several workers on a metered release;
* an opt-in NetworkPolicy.

The image these tests run in carries no helm, so the chart is checked as text here. During
the slice it was rendered with helm 3.16.4 (`lint --strict`, `template` for one pod, high
availability, Google metering under high availability, OpenShift), the three refusals were
seen to fire with their messages, the one-pod render was diffed against P0.8's (labels and
probes only), and chart-verifier 1.16.1 passed as before.
"""
import os
import re
import sys

import pytest
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from hub import cnapp_api                                               # noqa: E402
from store import cnapp_backend                                         # noqa: E402

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient                              # noqa: E402

CHART = os.path.join(ROOT, "deploy", "helm", "overwatch-hub")
TPL = os.path.join(CHART, "templates")


def _text(*parts):
    with open(os.path.join(*parts), encoding="utf-8") as f:
        return f.read()


def _define(name):
    src = _text(TPL, "_helpers.tpl") + "\n\n"
    m = re.search(r'\{\{-? define "%s" -?\}\}(.*?)\{\{-? end -?\}\}\n\n' % re.escape(name),
                  src, re.S)
    assert m, name
    return m.group(1)


# ── 1. the probes ─────────────────────────────────────────────────────────────


class _Be:
    def __init__(self, fail=None):
        self.fail = fail
        self.calls = 0

    def query_one(self, sql, params=()):
        self.calls += 1
        if self.fail:
            raise self.fail
        return {"1": 1}


class _Registry:
    def __init__(self, be):
        self._be = be


class _Svc:
    def __init__(self, be):
        self.registry = _Registry(be)


def _client(be, static_dir=None):
    return TestClient(cnapp_api.create_hosted_app(_Svc(be), static_dir=static_dir))


def test_healthz_answers_without_a_session_and_without_the_database():
    be = _Be(fail=RuntimeError("database is down"))
    r = _client(be).get("/healthz")
    assert r.status_code == 200 and r.json() == {"status": "ok"}
    assert be.calls == 0, "liveness must not depend on the database (a restart cures nothing)"


def test_readyz_is_ready_only_when_the_database_answers():
    be = _Be()
    r = _client(be).get("/readyz")
    assert r.status_code == 200 and r.json() == {"status": "ready"}
    assert be.calls == 1


def test_readyz_says_not_ready_and_leaks_nothing_when_the_database_does_not_answer():
    secret = "postgresql://overwatch:hunter2@db.internal:5432/ow"
    r = _client(_Be(fail=RuntimeError("could not connect to " + secret))).get("/readyz")
    assert r.status_code == 503
    assert r.json() == {"status": "not ready"}
    assert "hunter2" not in r.text and "db.internal" not in r.text


def test_readyz_against_a_real_backend(tmp_path):
    # Opened as hub/cnapp_server opens it: FastAPI runs a sync route in its threadpool,
    # so a same-thread SQLite connection would make every probe "not ready".
    be = cnapp_backend.backend_for(f"sqlite:///{tmp_path / 'p.db'}", check_same_thread=False)
    try:
        assert _client(be).get("/readyz").status_code == 200
    finally:
        be.close()


def test_the_probes_beat_the_consoles_catch_all(tmp_path):
    """The console's history fallback answers any unknown path with index.html and a
    200, which would make a dead database look ready. The probes are registered first."""
    static = tmp_path / "dist"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_text("<!doctype html><title>console</title>",
                                       encoding="utf-8")
    c = _client(_Be(fail=RuntimeError("down")), static_dir=str(static))
    assert c.get("/some/console/route").text.startswith("<!doctype html>")   # fallback works
    r = c.get("/readyz")
    assert r.status_code == 503 and r.json() == {"status": "not ready"}
    assert c.get("/healthz").json() == {"status": "ok"}


def test_the_probes_are_not_in_any_api_description():
    app = cnapp_api.create_hosted_app(_Svc(_Be()))
    paths = {getattr(r, "path", None) for r in app.routes}
    assert {"/healthz", "/readyz"} <= paths
    assert app.openapi_url is None


# ── 2. the chart's probes call routes that exist ─────────────────────────────


def test_the_hub_container_probes_the_routes_the_app_serves():
    hub = _define("overwatch.hubContainer")
    paths = re.findall(r"path:\s*(/\S+)", hub)
    assert sorted(set(paths)) == ["/healthz", "/readyz"]
    assert re.search(r"readinessProbe:\s*\n\s*httpGet:\s*\n\s*path: /readyz", hub)
    assert re.search(r"livenessProbe:\s*\n\s*httpGet:\s*\n\s*path: /healthz", hub)
    assert "startupProbe:" in hub and "tcpSocket" not in hub
    app = cnapp_api.create_hosted_app(_Svc(_Be()))
    served = {getattr(r, "path", None) for r in app.routes}
    assert set(paths) <= served


def test_the_helm_test_asks_for_readiness_not_just_a_socket():
    t = _text(TPL, "tests", "test-connection.yaml")
    assert "/readyz" in t and "status == 200" in t
    assert "create_connection" not in t


def test_the_worker_has_no_probe_and_no_port():
    worker = _define("overwatch.workerContainer")
    assert "Probe" not in worker and "containerPort" not in worker


# ── 3. the two layouts ────────────────────────────────────────────────────────


def test_high_availability_is_off_by_default_and_the_default_is_one_pod():
    v = yaml.safe_load(_text(CHART, "values.yaml"))
    assert v["ha"]["enabled"] is False
    assert v["ha"]["workerReplicas"] == 1
    dep = _text(TPL, "deployment.yaml")
    assert re.search(r"\{\{- else \}\}[^{]*replicas: 1\s*\n\s*strategy:\s*\n\s*type: Recreate",
                     dep), "the one-pod layout keeps one replica and Recreate"
    assert '{{- if and .Values.worker.enabled (not $ha) }}' in dep


def test_high_availability_refuses_sqlite_and_a_second_metered_worker():
    ha = _define("overwatch.ha")
    assert 'hasPrefix "postgresql://"' in ha and ".Values.db.existingSecret" in ha
    assert ha.count("fail ") == 2
    assert 'include "overwatch.marketplace"' in ha and "workerReplicas" in ha
    # every high-availability artefact goes through the guard, so none renders around it
    for name in ("deployment.yaml", "worker-deployment.yaml", "pdb.yaml", "pvc.yaml"):
        assert 'include "overwatch.ha"' in _text(TPL, name), name


def test_high_availability_shares_no_volume():
    assert '(not (include "overwatch.ha" .))' in _text(TPL, "pvc.yaml")
    assert "persistentVolumeClaim" not in _text(TPL, "worker-deployment.yaml")
    dep = _text(TPL, "deployment.yaml")
    assert "if and .Values.persistence.enabled (not $ha)" in dep


def test_the_separate_worker_never_overlaps_itself():
    w = _text(TPL, "worker-deployment.yaml")
    assert re.search(r"strategy:\s*\n\s*type: Recreate", w)
    assert "replicas: {{ .Values.ha.workerReplicas }}" in w
    assert 'include "overwatch.workerContainer"' in w
    assert 'include "overwatch.reportingVolume"' in w, "Google metering follows the worker"


def test_the_disruption_budget_exists_only_with_replicas():
    pdb = _text(TPL, "pdb.yaml")
    assert pdb.count('include "overwatch.ha"') == 1 and "minAvailable" in pdb


@pytest.mark.parametrize("name", ["deployment.yaml", "service.yaml", "pdb.yaml"])
def test_the_service_and_budget_select_hub_pods_only(name):
    """With a separate worker Deployment the release's pods are not all hub pods; a
    Service selecting on the release alone would send console traffic to the worker."""
    assert "app.kubernetes.io/component: hub" in _text(TPL, name)


def test_the_worker_deployment_selects_worker_pods_only():
    w = _text(TPL, "worker-deployment.yaml")
    assert "app.kubernetes.io/component: worker" in w
    assert "component: hub" not in w


# ── 4. the NetworkPolicy ──────────────────────────────────────────────────────


def test_the_network_policy_is_opt_in_and_admits_only_the_hub_port():
    v = yaml.safe_load(_text(CHART, "values.yaml"))
    assert v["networkPolicy"]["enabled"] is False
    assert v["networkPolicy"]["ingressFrom"] == []
    np = _text(TPL, "networkpolicy.yaml")
    assert np.startswith("{{- /*") and "{{- if .Values.networkPolicy.enabled }}" in np
    assert re.findall(r"port: (\d+)", np) == ["8080"]
    assert "ingress: []" in np, "the worker accepts no connection"


def test_the_default_egress_ports_cover_the_fixed_port_destinations():
    ports = set(yaml.safe_load(_text(CHART, "values.yaml"))["networkPolicy"]["egressPorts"])
    # HTTPS APIs and identity providers, PostgreSQL, SMTP submission, syslog over TLS
    assert {443, 5432, 465, 587, 6514} <= ports
    rules = _define("overwatch.egressRules")
    assert "port: 53" in rules and "protocol: UDP" in rules


def test_the_values_schema_constrains_the_new_values():
    import json
    s = json.loads(_text(CHART, "values.schema.json"))["properties"]
    assert s["ha"]["properties"]["workerReplicas"]["minimum"] == 1
    assert s["networkPolicy"]["properties"]["egressPorts"]["items"]["maximum"] == 65535
