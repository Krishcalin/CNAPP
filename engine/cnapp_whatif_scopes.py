"""cnapp_whatif_scopes — each non-AWS cloud's own path search, for ``cnapp_whatif``.

``cnapp_whatif.simulate`` answers "what would this fix sever?" by running a provider's path
search on the stored graph before and after a change. The AWS search is ``aws_correlate``'s,
called by the hub. The other clouds search their graphs with ``cnapp_estate.enumerate_estate``
under their own vocabulary. This module rebuilds that call from the stored graph alone, with
the same inputs the scan used:

  gcp         sources: the internet and every workload identity provider the internet
              reaches; terminals: the administrator nodes and the crown jewels; one search
  azure       two searches, as azure_graph runs them: the internet to the crown-jewel blob
              containers, and the internet to the administrator nodes
  oracle      oracle_graph.search_ends: the internet and each user a path check fails
              on for a weak sign-in, to the tenancy's and the compartments'
              administrator nodes that a privilege edge reaches
  kubernetes  sources: every pod that holds an API token, and the internet when a pod is
              exposed (the exposed pods then start from the internet); terminals:
              cluster-admin and the crown jewels

Each provider's vocabulary and its "unconditioned" test are imported from its own graph
module, never copied. ``simulate`` checks the rebuilt search against the paths the scan
stored and says so when they differ, so a drift here cannot pass silently.

Pure: no I/O, no SDK, no clock.
"""
from __future__ import annotations

from typing import Callable, Dict, List, Sequence, Set, Tuple

from engine import aws_deepplane, cnapp_correlate as C, cnapp_estate
from engine.aws_graph import SecurityGraph

INTERNET = "internet"
ADMIN_KINDS = ("AdminCapability", "KubeAdminCapability")


def _crowns(g: SecurityGraph) -> Set[str]:
    return {n["id"] for n in g.nodes() if (n.get("props") or {}).get("crown_jewel")}


def _admins(g: SecurityGraph) -> Set[str]:
    return {n["id"] for k in ADMIN_KINDS for n in g.nodes(k)}


def _internet_reaches(g: SecurityGraph, kind: str) -> Set[str]:
    return {e["dst"] for e in g.edges("EXPOSED_TO")
            if e["src"] == INTERNET and (g.node(e["dst"]) or {}).get("kind") == kind}


def _search(g, sources, admins, crowns, uncond, vocab):
    if not sources or not (admins or crowns):
        return []
    return cnapp_estate.enumerate_estate(g, set(sources), set(admins), set(crowns), uncond,
                                         aws_deepplane.is_exploitable, lambda n: False,
                                         vocab=vocab).paths


def _gcp(g):
    from engine import gcp_graph as GG
    sources = {INTERNET} | _internet_reaches(g, "GcpWorkloadIdentityProvider")
    paths = _search(g, sources, _admins(g), _crowns(g), GG._uncond, GG.VOCAB)
    return paths, sorted(sources)


def _azure(g):
    from engine import azure_graph as AG
    crowns = {n["id"] for n in g.nodes("AzureBlobContainer")
              if (n.get("props") or {}).get("crown_jewel")}
    paths = (_search(g, {INTERNET}, set(), crowns, AG._uncond, AG.VOCAB)
             + _search(g, {INTERNET}, _admins(g), set(), AG._uncond, AG.VOCAB))
    return paths, [INTERNET]


def _oracle(g):
    from engine import oracle_graph as OG
    sources, admins = OG.search_ends(g)
    return _search(g, sources, admins, set(), OG._uncond, OG.VOCAB), sorted(sources)


def _kubernetes(g):
    from engine import k8s_kiem as KK
    sources = {e["src"] for e in g.edges("HAS_ROLE") if (e.get("props") or {}).get("api_token")}
    exposed = {e["dst"] for e in g.edges("EXPOSED_TO") if e["src"] == INTERNET}
    if exposed:
        sources = (sources - exposed) | {INTERNET}
    admins = {n["id"] for n in g.nodes("KubeAdminCapability")}
    paths = _search(g, sources, admins, _crowns(g) - admins,
                    lambda e: not e["props"].get("conditioned"), KK._VOCAB)
    return paths, sorted(sources)


_SEARCH: Dict[str, Callable] = {"gcp": _gcp, "azure": _azure, "oracle": _oracle,
                                "kubernetes": _kubernetes}
_VOCAB_OF = {"gcp": ("engine.gcp_graph", "VOCAB"), "azure": ("engine.azure_graph", "VOCAB"),
             "oracle": ("engine.oracle_graph", "VOCAB"), "kubernetes": ("engine.k8s_kiem", "_VOCAB")}


def supported(provider: str) -> bool:
    return provider in _SEARCH


def path_kinds(provider: str) -> Tuple[str, ...]:
    import importlib
    mod, name = _VOCAB_OF[provider]
    return tuple(getattr(importlib.import_module(mod), name).path_edges)


def evaluate(provider: str, graph: dict) -> List[dict]:
    """The provider's ranked paths over a node-link ``graph``, cut to the list the scan
    keeps (``cnapp_correlate.TOP_N``)."""
    paths, _entries = _SEARCH[provider](SecurityGraph.from_dict(graph))
    return [p.to_dict() for p in cnapp_estate.total_order(paths)[:C.TOP_N]]


def entries(provider: str, graph: dict) -> List[str]:
    """Where the provider's paths start in ``graph``: the reachability walk starts there."""
    return _SEARCH[provider](SecurityGraph.from_dict(graph))[1]


def simulate(provider: str, graph, stored_paths: Sequence[dict], changes: Sequence[dict]) -> dict:
    """``cnapp_whatif.simulate`` with the provider's own search."""
    from engine import cnapp_whatif
    if graph is None:
        raise cnapp_whatif.ChangeError("this scan stored no graph, so a change cannot be simulated")
    return cnapp_whatif.simulate(graph, stored_paths, changes,
                                 evaluate=lambda gd: evaluate(provider, gd),
                                 path_kinds=path_kinds(provider),
                                 entries=entries(provider, graph))
