"""F8 of docs/MULTICLOUD_ROADMAP.md — cnapp_correlate (the attack-path engine with its
vocabulary passed in) and cnapp_kinds (the vocabulary as data).

The roadmap's ratchet: a differential test against the FROZEN aws_correlate on the
golden graphs and on randomised graphs. For the AWS vocabulary the two engines must be
indistinguishable; with a set of admin terminals the neutral engine must equal the union
of one frozen call per terminal.
"""
import json
import os
import random
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from engine import aws_correlate as ref
from engine import aws_deepplane
from engine import cnapp_correlate as C
from engine import cnapp_kinds as K
from engine.aws_graph import SecurityGraph


def _uncond(e):
    return not e["props"].get("conditioned") and not e["props"].get("has_condition")


def _run_ref(g, admin):
    threatened = {e["dst"] for e in g.edges("THREAT_ON")}
    return ref.enumerate_paths(g, {"internet"}, admin, ref.crown_nodes(g), _uncond,
                               aws_deepplane.is_exploitable, lambda n: n in threatened)


def _run_neutral(g, admins, vocab=C.AWS):
    threatened = {e["dst"] for e in g.edges("THREAT_ON")}
    return C.enumerate_paths(g, {"internet"}, admins, C.crown_nodes(g), _uncond,
                             aws_deepplane.is_exploitable, lambda n: n in threatened,
                             vocab=vocab)


def _kind_of(g):
    return lambda n: (g.node(n) or {}).get("kind")


# ── the vocabulary is the frozen constants, derived ──────────────────────────
def test_the_aws_vocabulary_is_exactly_the_frozen_constants():
    assert C.AWS.path_edges == ref.E_PATH
    assert C.AWS.public_crown_kinds == ref.CROWN_DATASTORE_KINDS
    assert C.AWS.exploit_kinds == ref._EXPLOIT_KINDS
    assert C.AWS.exclude_kinds == ref.EXCLUDE_KINDS
    assert C.AWS.image_kinds == {"ECRImage"} and C.AWS.object_store_kinds == {"S3Bucket"}


def test_every_remediation_hint_matches_the_frozen_engine():
    for kind in sorted(K.KINDS) + ["NotAKind", None]:
        assert C.remediation_by_kind(kind) == ref.remediation_by_kind(kind), kind


def test_a_public_crown_store_can_never_be_a_choke():
    with pytest.raises(ValueError):
        K.KindInfo("X", "gcp", "DataStore", public_crown_capable=True)


# ── a randomised estate ──────────────────────────────────────────────────────
_KINDS = ("NetworkInterface", "EC2Instance", "InstanceProfile", "IAMRole", "IAMUser",
          "LoadBalancer", "LambdaFunction", "ECSFargateTask", "S3Bucket", "RDSInstance",
          "DynamoDBTable", "KinesisStream", "ECRImage", "IAMPrincipal")
_PATH_KINDS = sorted(ref.E_PATH)


def _random_graph(rng, accounts=1):
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    nodes = []
    for a in range(accounts):
        acct = f"{a + 1:012d}"
        g.add_node(f"capability:admin:{acct}", "AdminCapability", account=acct)
        nodes.append(f"capability:admin:{acct}")
        for i in range(rng.randint(5, 14)):
            kind = rng.choice(_KINDS)
            nid = f"arn:aws:x:us-east-1:{acct}:{kind.lower()}/{i}"
            props = {"crown_jewel": True} if kind in ("S3Bucket", "RDSInstance", "DynamoDBTable",
                                                      "KinesisStream") and rng.random() < .6 else {}
            if props and rng.random() < .5:
                props["public"] = True
            g.add_node(nid, kind, **props)
            nodes.append(nid)
    for _ in range(rng.randint(3, 6)):
        cve = f"CVE-2024-{rng.randint(1000, 9999)}"
        g.add_node(cve, "Vulnerability")
        host = rng.choice(nodes)
        g.add_edge(host, cve, "HAS_VULN", kev=rng.random() < .3,
                   epss=rng.choice([None, 0.1, 0.9]),
                   exploit_available=rng.choice(["YES", "NO", ""]),
                   reachable_service=rng.choice([None, "tcp/443"]), cve=cve)
    for _ in range(rng.randint(len(nodes), 3 * len(nodes))):
        src = rng.choice(["internet"] + nodes)
        dst = rng.choice(nodes)
        if src == dst:
            continue
        kind = rng.choice(_PATH_KINDS + ["RUNS_IMAGE", "THREAT_ON"])
        g.add_edge(src, dst, kind, conditioned=rng.random() < .25,
                   has_condition=rng.random() < .1)
    return g


@pytest.mark.parametrize("seed", range(120))
def test_one_admin_terminal_matches_the_frozen_engine(seed):
    g = _random_graph(random.Random(seed))
    admin = g.nodes("AdminCapability")[0]["id"]
    want, got = _run_ref(g, admin), _run_neutral(g, {admin})
    assert got == want, f"seed {seed}: the neutral engine diverged from aws_correlate"
    kind_of = _kind_of(g)
    assert C.choke_points(got, kind_of) == ref.choke_points(want, kind_of)
    assert C.minimal_cut(got, kind_of) == ref.minimal_cut(want, kind_of)


@pytest.mark.parametrize("seed", range(60))
def test_a_set_of_admin_terminals_equals_one_frozen_call_per_terminal(seed):
    g = _random_graph(random.Random(1000 + seed), accounts=3)
    admins = sorted(n["id"] for n in g.nodes("AdminCapability"))
    union = []
    for i, a in enumerate(admins):
        threatened = {e["dst"] for e in g.edges("THREAT_ON")}
        union += ref.enumerate_paths(
            g, {"internet"}, a, ref.crown_nodes(g) if i == 0 else [], _uncond,
            aws_deepplane.is_exploitable, lambda n: n in threatened)
    assert len(union) < C.ENUM_BUDGET, "the shared path budget tripped; widen the generator"
    assert _run_neutral(g, set(admins)) == ref.rank(union)[:C.TOP_N]


@pytest.mark.parametrize("estate", ["empty", "exposed"])
def test_the_golden_graphs_match_the_frozen_engine(estate):
    with open(os.path.join(HERE, "golden", estate, "graph.json"), encoding="utf-8") as fh:
        g = SecurityGraph.from_dict(json.load(fh))
    admin = g.nodes("AdminCapability")[0]["id"]
    want, got = _run_ref(g, admin), _run_neutral(g, {admin})
    assert got == want
    if estate == "exposed":
        assert got, "the exposed golden must carry a path, or this comparison is vacuous"


# ── what the vocabulary buys: another cloud's kinds score like their AWS twins ──
def test_a_non_aws_object_store_is_scored_as_a_public_crown():
    """A public GCS bucket holding crown data is a direct public-crown terminal. The
    frozen engine knows only S3Bucket, so it scores the same bucket as an ordinary node
    and records no path; a vocabulary that declares the kind scores it."""
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    bucket = "//storage.googleapis.com/projects/_/buckets/pii"
    g.add_node(bucket, "GcsBucket", crown_jewel=True, public=True)
    g.add_edge("internet", bucket, "EXPOSED_TO")
    gcp = C.Vocabulary(providers=("gcp",), edge_roles=dict(K.EDGE_ROLES),
                       public_crown_kinds=frozenset({"GcsBucket"}),
                       object_store_kinds=frozenset({"GcsBucket"}),
                       exploit_kinds=frozenset({"GceInstance"}),
                       image_kinds=frozenset({"ArtifactImage"}),
                       exclude_kinds=frozenset({"InternetSource", "GcsBucket"}),
                       remediation_hints={})
    assert _run_ref(g, None) == [], "the frozen engine misses it (the reason F8 exists)"
    (p,) = _run_neutral(g, set(), vocab=gcp)
    assert p.direct_public_crown and p.terminal == bucket and p.severity == "CRITICAL"
