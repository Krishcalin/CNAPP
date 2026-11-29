"""Golden outputs for Azure, Google Cloud, Kubernetes, Oracle and Alibaba Cloud: the AWS harness
(tests/test_aws_golden_parity.py) for every other cloud.

Each cloud's exposed fake estate (the one its own tests are written against) is scanned
end to end through its provider's evaluate, with the collection clock frozen, and the
hub's projection of the scan (``serialize_scanner``: the results, the finding catalog,
the graph, the attack paths, the choke points, the coverage and every inventory block)
is compared BYTE FOR BYTE with the golden copy under ``tests/golden/clouds/``.

A refactor that is meant to change nothing must leave this green. A change that is
meant to alter a cloud's output regenerates the goldens deliberately, with the reason in
the commit:

    python tests/test_cloud_golden_parity.py --update

Nothing is masked: with the clock frozen two runs are identical (a test below proves it),
and a field that needed masking would be a field nobody noticed changing. Goldens are
stored LF, as the AWS ones are.
"""
from __future__ import annotations

import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

GOLDEN = os.path.join(HERE, "golden", "clouds")


def _azure():
    import _fake_azure as F
    from engine import azure_checks, azure_inventory as I
    return azure_checks.evaluate(I.collect(F.FakeResourceGraph(F.exposed_estate()), F.SCOPE))


def _gcp():
    import time
    from unittest import mock

    import _fake_gcp as F
    from engine import gcp_checks, gcp_inventory
    # The fixtures date their ages from the wall clock (``_days_ago``: the plugin stamps
    # ``collected_at`` from ``time.time()``). With the collection clock frozen, the wall
    # clock is frozen to the same instant, so an age is the fixture's (10 days), not its
    # distance from today, and the golden does not change from one day to the next.
    with mock.patch.object(time, "time", return_value=F.COLLECTED_AT):
        snap = gcp_inventory.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE,
                                     clock=lambda: F.COLLECTED_AT)
        return gcp_checks.evaluate(snap)


def _kubernetes():
    import _fake_k8s as F
    from engine import k8s_checks as K, k8s_source as S
    t = F.FakeApiServer(F.exposed_cluster(), issuer="https://oidc.example/cluster")
    return K.evaluate(S.collect(t), S.discover(t), issuer=S.read_issuer(t))


def _oracle():
    import _fake_oracle as F
    from engine import oracle_checks as C, oracle_inventory as I
    return C.evaluate(I.collect(F.FakeIdentity(), F.SCOPE, clock=lambda: F.COLLECTED_AT))


def _alibaba():
    import _fake_alibaba as F
    from engine import ali_checks as C, ali_inventory as I
    return C.evaluate(I.collect(F.FakeRam(), F.SCOPE, clock=lambda: F.COLLECTED_AT))


ESTATES = {"azure": _azure, "gcp": _gcp, "kubernetes": _kubernetes, "oracle": _oracle,
           "alibaba": _alibaba}

#: Clouds whose scan builds no graph yet, each with why. Their goldens must hold NO graph,
#: so the day one arrives this entry has to go and the graph is pinned like the others.
GRAPHLESS = {"alibaba": "first slice: RAM users and two checks, no access graph yet"}


def render(name: str) -> str:
    from hub.cnapp_service import serialize_scanner
    payload = serialize_scanner(ESTATES[name]())
    return json.dumps(payload, sort_keys=True, indent=1, default=str) + "\n"


def _golden_path(name: str) -> str:
    return os.path.join(GOLDEN, f"{name}.serialized.json")


@pytest.mark.parametrize("name", sorted(ESTATES))
def test_each_clouds_output_is_byte_identical_to_its_golden(name):
    path = _golden_path(name)
    assert os.path.exists(path), (f"{path} is missing: run "
                                  f"`python tests/test_cloud_golden_parity.py --update`")
    with open(path, encoding="utf-8", newline=None) as f:
        golden = f.read()
    live = render(name)
    if live != golden:
        a, b = golden.splitlines(), live.splitlines()
        i = next((k for k in range(min(len(a), len(b))) if a[k] != b[k]), min(len(a), len(b)))
        pytest.fail(
            f"{name} differs from its golden at line {i + 1}:\n"
            f"  golden: {a[i][:160] if i < len(a) else '<end>'}\n"
            f"  live  : {b[i][:160] if i < len(b) else '<end>'}\n"
            f"If this cloud's output was MEANT to change, regenerate with "
            f"`python tests/test_cloud_golden_parity.py --update` and say why in the commit.")


def test_two_runs_are_identical():
    for name in ESTATES:
        assert render(name) == render(name), f"{name}: two scans of one estate differ"


def test_every_golden_holds_findings_and_a_graph():
    """A golden that holds nothing would pass every refactor: each must carry results and
    a graph, so a change to either is seen."""
    for name in ESTATES:
        with open(_golden_path(name), encoding="utf-8") as f:
            data = json.load(f)
        assert data.get("results"), f"{name}: no results"
        if name in GRAPHLESS:
            assert GRAPHLESS[name] and data.get("graph") is None,                 f"{name} has a graph now: drop it from GRAPHLESS"
            assert data.get("finding_catalog"), f"{name}: no findings"
            continue
        assert (data.get("graph") or {}).get("nodes"), f"{name}: no graph"


def _update() -> None:
    os.makedirs(GOLDEN, exist_ok=True)
    for name in sorted(ESTATES):
        with open(_golden_path(name), "w", encoding="utf-8", newline="\n") as f:
            f.write(render(name))
        print(f"golden written: {name}")


if __name__ == "__main__":
    if "--update" in sys.argv:
        _update()
    else:
        print(__doc__)
