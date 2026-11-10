"""F8 of docs/MULTICLOUD_ROADMAP.md — cnapp_correlate (the attack-path engine with its
vocabulary passed in) and cnapp_kinds (the vocabulary as data).

The roadmap's ratchet: a differential test against the FROZEN aws_correlate on the
golden graphs and on randomised graphs. For the AWS vocabulary the two engines must be
indistinguishable; with a set of admin terminals the neutral engine must equal the union
of one frozen call per terminal.

With one deliberate exception (review R-09): where an (entry, terminal) pair has more
routes than PER_PAIR_CAP keeps, the frozen engine keeps the first ones its walk meets and
this one keeps the highest-ranked. There the differential does not relax to "anything
goes": the oracle is the frozen engine with its cap lifted, cut to each pair's best
PER_PAIR_CAP routes, and below the cap the frozen engine itself is still the oracle.
"""
import json
import os
import random
import sys
from collections import Counter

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


def _frozen_uncapped(g, admin, crowns, monkeypatch):
    """Every route the FROZEN engine finds with its per-pair cap lifted, ranked. The
    walk is the same walk (the cap only decides what is recorded), so this is the
    population a cap that keeps the best routes must choose from."""
    threatened = {e["dst"] for e in g.edges("THREAT_ON")}
    with monkeypatch.context() as m:
        m.setattr(ref, "PER_PAIR_CAP", 10 ** 9)
        full = ref.enumerate_paths(g, {"internet"}, admin, crowns, _uncond,
                                   aws_deepplane.is_exploitable, lambda n: n in threatened,
                                   top_n=10 ** 9)
    assert len(full) < C.ENUM_BUDGET, "the uncapped oracle hit the path budget"
    return full


def _overflows(paths) -> bool:
    counts = Counter((p.entry, p.terminal) for p in paths)
    return any(n > C.PER_PAIR_CAP for n in counts.values())


def _best_per_pair(ranked):
    """The first PER_PAIR_CAP routes of each pair in a ranked list. ``rank`` is a stable
    sort, so these are each pair's highest-ranked routes, ties going to the one the walk
    met first, and they stay in ranked order."""
    seen, out = Counter(), []
    for p in ranked:
        k = (p.entry, p.terminal)
        if seen[k] < C.PER_PAIR_CAP:
            out.append(p)
            seen[k] += 1
    return out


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
def test_one_admin_terminal_matches_the_frozen_engine(seed, monkeypatch):
    g = _random_graph(random.Random(seed))
    admin = g.nodes("AdminCapability")[0]["id"]
    want, got = _run_ref(g, admin), _run_neutral(g, {admin})
    full = _frozen_uncapped(g, admin, ref.crown_nodes(g), monkeypatch)
    if _overflows(full):
        # R-09: the frozen engine kept the first routes it met; this one keeps the best.
        assert got == _best_per_pair(full)[:C.TOP_N], f"seed {seed}"
    else:
        assert got == want, f"seed {seed}: the neutral engine diverged from aws_correlate"
        assert want == _best_per_pair(full)[:C.TOP_N], "below the cap the oracle IS frozen"
    kind_of = _kind_of(g)
    assert C.choke_points(got, kind_of) == ref.choke_points(got, kind_of)
    assert C.minimal_cut(got, kind_of) == ref.minimal_cut(got, kind_of)


@pytest.mark.parametrize("seed", range(60))
def test_a_set_of_admin_terminals_equals_one_frozen_call_per_terminal(seed, monkeypatch):
    g = _random_graph(random.Random(1000 + seed), accounts=3)
    admins = sorted(n["id"] for n in g.nodes("AdminCapability"))
    union, full = [], []
    for i, a in enumerate(admins):
        threatened = {e["dst"] for e in g.edges("THREAT_ON")}
        crowns = ref.crown_nodes(g) if i == 0 else []
        union += ref.enumerate_paths(
            g, {"internet"}, a, crowns, _uncond,
            aws_deepplane.is_exploitable, lambda n: n in threatened)
        full += _frozen_uncapped(g, a, crowns, monkeypatch)
    assert len(union) < C.ENUM_BUDGET, "the shared path budget tripped; widen the generator"
    got = _run_neutral(g, set(admins))
    if _overflows(full):
        assert got == _best_per_pair(ref.rank(full))[:C.TOP_N], f"seed {1000 + seed}"
    else:
        assert got == ref.rank(union)[:C.TOP_N]
        assert got == _best_per_pair(ref.rank(full))[:C.TOP_N]


def test_the_differential_reaches_the_per_pair_cap_on_some_seeds(monkeypatch):
    """Without this, the capped branch above could go unexercised and the oracle with
    it. Measured when written: seeds 1003, 1018, 1033 and 1044 overflow a pair."""
    hit = []
    for seed in range(60):
        g = _random_graph(random.Random(1000 + seed), accounts=3)
        admins = sorted(n["id"] for n in g.nodes("AdminCapability"))
        full = []
        for i, a in enumerate(admins):
            full += _frozen_uncapped(g, a, ref.crown_nodes(g) if i == 0 else [], monkeypatch)
        if _overflows(full):
            hit.append(seed)
    assert hit, "no randomised graph reaches PER_PAIR_CAP; widen the generator"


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


# ── R-09: a full pair keeps its best routes, and says it was full ───────────
def _detour_graph(conditioned_detours, unconditioned_detours=0):
    """internet -> ENI -> EC2 -> profile -> role/app, which escalates straight to admin
    (unconditioned), plus detours role/app -CAN_ASSUME-> role/detour -CAN_PRIVESC_TO->
    admin. CAN_ASSUME sorts before CAN_PRIVESC_TO, so the walk meets every detour before
    the direct escalation; an unconditioned detour (``a-*``) sorts before a conditioned
    one (``b-*``)."""
    g = SecurityGraph()
    acct = "111111111111"
    role, admin = f"arn:aws:iam::{acct}:role/app", f"capability:admin:{acct}"
    g.add_node("internet", "InternetSource")
    g.add_node("eni-1", "NetworkInterface")
    g.add_node("i-1", "EC2Instance")
    g.add_node("ip-1", "InstanceProfile")
    g.add_node(role, "IAMRole", account=acct)
    g.add_node(admin, "AdminCapability", account=acct)
    g.add_edge("internet", "eni-1", "EXPOSED_TO")
    g.add_edge("eni-1", "i-1", "ATTACHED_TO")
    g.add_edge("i-1", "ip-1", "HAS_INSTANCE_PROFILE")
    g.add_edge("ip-1", role, "HAS_ROLE")
    g.add_edge(role, admin, "CAN_PRIVESC_TO", conditioned=False)
    for prefix, n, cond in (("a", unconditioned_detours, False),
                            ("b", conditioned_detours, True)):
        for i in range(n):
            r = f"arn:aws:iam::{acct}:role/{prefix}-detour-{i:02d}"
            g.add_node(r, "IAMRole", account=acct)
            g.add_edge(role, r, "CAN_ASSUME", has_condition=cond)
            g.add_edge(r, admin, "CAN_PRIVESC_TO", conditioned=False)
    return g, admin, role


def _neutral(g, admin, stats=None):
    return C.enumerate_paths(g, {"internet"}, {admin}, set(), _uncond,
                             aws_deepplane.is_exploitable, lambda n: False, stats=stats)


def _frozen(g, admin):
    return ref.enumerate_paths(g, {"internet"}, admin, set(), _uncond,
                               aws_deepplane.is_exploitable, lambda n: False)


def test_r09_the_direct_escalation_survives_a_pair_full_of_conditioned_detours():
    g, admin, role = _detour_graph(conditioned_detours=30)
    stats = {}
    paths = _neutral(g, admin, stats)
    top = paths[0]
    assert (top.score, top.severity, top.conditioned) == (80, "CRITICAL", False)
    assert top.nodes[-2:] == (role, admin), "the direct escalation itself"
    assert len(paths) == C.PER_PAIR_CAP, "the cap still bounds the pair"
    assert stats["pair_cap_hit"] is True and stats["capped_pairs"] == 1
    # The frozen engine, which every per-account AWS scan still runs, keeps the defect:
    # 25 detours met first fill the pair and the direct path is never recorded.
    frozen = _frozen(g, admin)
    assert (frozen[0].score, frozen[0].severity, frozen[0].conditioned) == (24, "LOW", True)
    assert not any(p.nodes[-2:] == (role, admin) for p in frozen)


def test_r09_a_pair_at_exactly_the_cap_is_not_capped_and_matches_the_frozen_engine():
    g, admin, role = _detour_graph(conditioned_detours=C.PER_PAIR_CAP - 1)
    stats = {}
    paths = _neutral(g, admin, stats)
    assert len(paths) == C.PER_PAIR_CAP
    assert stats["pair_cap_hit"] is False and stats["capped_pairs"] == 0
    assert paths == _frozen(g, admin)


@pytest.mark.parametrize("uncond, cond", [(0, 30), (25, 10), (30, 30), (12, 40)])
def test_r09_a_full_pair_keeps_exactly_its_highest_ranked_routes(uncond, cond, monkeypatch):
    """Against the oracle: the frozen engine with its cap lifted, cut to each pair's
    best PER_PAIR_CAP. (25, 10) fills the pair with unconditioned routes before any
    conditioned one arrives, so the conditioned ones are refused without being scored,
    and the shorter direct route still displaces the last-met detour."""
    g, admin, role = _detour_graph(conditioned_detours=cond, unconditioned_detours=uncond)
    got = _neutral(g, admin)
    full = _frozen_uncapped(g, admin, set(), monkeypatch)
    assert _overflows(full)
    assert got == _best_per_pair(full)[:C.TOP_N]
    assert any(p.nodes[-2:] == (role, admin) for p in got)
    # and never worse than the frozen engine's choice, route for route
    keys = lambda ps: sorted((-p.score, -p.impact, len(p.edges)) for p in ps)  # noqa: E731
    assert all(a <= b for a, b in zip(keys(got), keys(_frozen(g, admin))))


def test_r09_an_empty_search_reports_no_cap_hit():
    stats = {}
    assert C.enumerate_paths(SecurityGraph(), {"internet"}, set(), set(), _uncond,
                             aws_deepplane.is_exploitable, lambda n: False, stats=stats) == []
    assert stats["pair_cap_hit"] is False and stats["capped_pairs"] == 0
