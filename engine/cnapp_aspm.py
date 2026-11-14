#!/usr/bin/env python3
"""cnapp_aspm.py — code -> image -> workload provenance, its tiers, and the SLA and KRA of
code findings (AccuKnox parity P1.8 / P1.10).

THE JOIN

    code finding (account, weakness, repo)    ``code_findings``: stored rows grouped by
                                                 what they are, not by the node a document
                                                 happened to be owned onto
      -> sighting (repository, commit)          the scan that reported it (SARIF
                                                 versionControlProvenance), schema v43
      -> attestation (repository, commit -> sha256 subject digest)   engine/cnapp_attest
      -> image node with THAT digest            the scan graph (ECRImage, by digest only)
      -> workload that RUNS_IMAGE it            a running task or pod, in a scan inside
                                                 the freshness bound
      -> on an attack path or not               internet-reachable over E_PATH and reaching
                                                 a crown datastore or an admin capability,
                                                 or a hop of a stored ranked path

Every link is an exact match: a full commit id, a full sha256 digest. A tag never joins,
a short SHA never joins, and an image node keyed by tag carries no digest and is skipped.

THE TIERS (ranking follows them, in this order)

    running_on_path         a running workload on an attack path runs the image
    running                 a running workload runs the image
    unknown                 the chain breaks somewhere: no repository or commit on the
                            scan, no attestation for the commit, a runtime view that is not
                            fresh, or only an UNVERIFIED attestation saying "not running"
    built_not_seen_running  a VERIFIED attestation says what the commit built, every
                            account in scope was observed within the bound without it, and
                            no running workload of the same image repository runs a digest
                            no attestation explains (an index vs per-platform digest)

``unknown`` ranks ABOVE ``built_not_seen_running`` on purpose: a finding nobody could
place may be running, and "provenance unknown" must never read as "not running".

Only a running Fargate task or a pod counts as running. An ACTIVE ECS task definition is a
reference, not a running task, and a Fargate digest the scanner resolved from the image TAG
(``digest_from_tag`` on the edge) is not proof either.

LIMITS, STATED: the join is per commit, so in a monorepo every image built from a commit
inherits every finding at that commit; only ECR images draw image nodes (an EKS pod
running a GHCR or Docker Hub image is not joined); the generic Kubernetes plugin draws no
pod images yet.

VERIFIED AND UNVERIFIED

Each join says which attestations it rests on and whether they verified
(``cnapp_attest.evaluate`` against today's trust root). An unverified attestation may
RAISE a finding's tier (the risk it points at is shown, labelled unverified) and may never
LOWER it: an unverified "built into an image nothing runs" leaves the finding ``unknown``.
``verified_tier`` is the tier verified evidence alone establishes.

STALENESS

A runtime claim is only as fresh as the scan that saw it. A workload seen running in a
scan older than ``RUNTIME_MAX_AGE_DAYS`` does not make a finding ``running``; it makes it
``unknown``, with the date. Nothing here is persisted: tiers are computed on every read
from the latest graph, so a workload that has gone stops counting the moment a scan says
so.

THE SLA (P1.10)

A code finding (one weakness in one repository) is remediated when every engine that
reported it has run a later COMPLETE scan, on every branch it was seen on, that did not
report it (``code_sla``). A run that says it did not finish never clears anything, nor does
another engine's run or another branch's. A repository that stopped being scanned has
remediated nothing: its open findings stay open, and their state counts as NOT EVALUATED in
the KRAs (an interval, never a pass). Clocks, MTTR and the closure rate are ``aws_sla``'s;
the verdicts are ``aws_kra``'s.

Pure: no I/O, no clock (``now`` is an argument), no persistence.
"""
from __future__ import annotations

import datetime
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from engine import aws_correlate, aws_kra, aws_sla, cnapp_attest
from engine.aws_graph import SecurityGraph

DAY = aws_sla.DAY
RUNTIME_MAX_AGE_DAYS = 7
STREAM_MAX_AGE_DAYS = 30
MAX_HOPS = 64

TIER_ON_PATH = "running_on_path"
TIER_RUNNING = "running"
TIER_UNKNOWN = "unknown"
TIER_BUILT = "built_not_seen_running"
TIER_ORDER: Tuple[str, ...] = (TIER_ON_PATH, TIER_RUNNING, TIER_UNKNOWN, TIER_BUILT)
TIER_RANK = {t: i for i, t in enumerate(TIER_ORDER)}
TIER_LABEL = {TIER_ON_PATH: "running on an attack path", TIER_RUNNING: "running",
              TIER_UNKNOWN: "provenance unknown", TIER_BUILT: "built, not seen running"}

#: Workload kinds whose RUNS_IMAGE edge is evidence the image RUNS: a task the scan found
#: RUNNING (describe_tasks), a pod the cluster API listed.
RUNNING_KINDS = {"ECSFargateTask": "running Fargate task", "KubePod": "pod"}
#: Kinds whose edge says only that a definition REFERENCES the image. An ACTIVE task
#: definition is not a running task, so it never makes a finding "running".
DEFINITION_KINDS = {"ECSTaskDefinition": "ACTIVE ECS task definition"}
ADMIN_KINDS = ("AdminCapability", "KubeAdminCapability")

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
AGE_BUCKETS: Tuple[Tuple[Optional[int], str], ...] = (
    (7, "0-7 days"), (30, "8-30 days"), (90, "31-90 days"), (None, "over 90 days"))

NO_REPO = ("the scan that reported it named no repository (SARIF versionControlProvenance, "
           "or source_repo on the ingest request)")
NO_REPO_SUBJECT = "(no repository recorded)"

_DIGEST_EXACT = re.compile(r"^sha256:[0-9a-f]{64}$")
_DIGEST_TAIL = re.compile(r"[@/](sha256:[0-9a-f]{64})$")


def _iso(epoch) -> str:
    if not epoch:
        return "never"
    return datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC")


def finding_key(row: Mapping) -> str:
    return "%s|%s|%s" % (row.get("account") or "", row.get("node_id") or "",
                         row.get("weakness_id") or "")


def _sev(row: Mapping) -> str:
    return str(row.get("severity") or "").upper()


def _tools(row: Mapping) -> List[str]:
    """The engines that reported a finding: its sources (``ingest:<tool>``), else its tool."""
    out = sorted({str(s).split(":", 1)[1] if str(s).startswith("ingest:") else str(s)
                  for s in (row.get("sources") or []) if s})
    return out or [str(row.get("source_tool") or "")]


# ── the runtime side ─────────────────────────────────────────────────────────

def image_digest(node: Optional[Mapping]) -> Optional[str]:
    """The sha256 digest an image node IS, or None. The ``digest`` prop must be exactly a
    digest; failing that, the node id must END in one (``repo@sha256:..`` or the
    repository-ARN form ``../sha256:..``). A node keyed by tag has neither."""
    if not node:
        return None
    raw = str((node.get("props") or {}).get("digest") or "").strip().lower()
    if _DIGEST_EXACT.match(raw):
        return raw
    m = _DIGEST_TAIL.search(str(node.get("id") or "").lower())
    return m.group(1) if m else None


@dataclass(frozen=True)
class Workload:
    account: str
    node_id: str
    kind: str
    running: bool
    on_path: bool
    label: str
    repository: str = ""        # the image's repository as the scan named it (ECR name)
    #: a running task whose digest the scanner resolved from a TAG: it runs SOME image of
    #: that repository, and which one is not known
    digest_unproven: bool = False


def image_repository(name: Optional[str]) -> str:
    """The repository path of an image name or reference, without registry host, tag or
    digest, lower-cased: ``123.dkr.ecr.us-east-1.amazonaws.com/team/api:v2`` and
    ``team/api@sha256:..`` are both ``team/api``. Used only to notice that a workload runs
    ANOTHER digest of an attested image, never as a join key."""
    s = str(name or "").split("@", 1)[0].strip()
    if "/" in s:
        head, rest = s.split("/", 1)
        if "." in head or ":" in head or head == "localhost":
            s = rest
    last = s.rsplit("/", 1)[-1]
    if ":" in last:
        s = s.rsplit(":", 1)[0]
    return s.lower()


@dataclass(frozen=True)
class RuntimeView:
    """What one account's latest scan saw running, and whether it is fresh enough to say."""
    account: str
    observed_epoch: Optional[int]
    fresh: bool
    reason: str
    by_digest: Mapping[str, Tuple[Workload, ...]]
    has_graph: bool = True

    def to_dict(self) -> dict:
        return {"account": self.account, "observed_epoch": self.observed_epoch,
                "fresh": self.fresh, "reason": self.reason, "has_graph": self.has_graph,
                "images": len(self.by_digest),
                "running_workloads": len({w.node_id for ws in self.by_digest.values()
                                          for w in ws if w.running})}


def runtime_view(account: str, graph_dict: Optional[Mapping], *,
                 attack_paths: Optional[Sequence[Mapping]] = None,
                 observed_epoch: Optional[int], now: int,
                 max_age_days: int = RUNTIME_MAX_AGE_DAYS) -> RuntimeView:
    """Index the graph's RUNS_IMAGE edges by image digest, with each workload's running
    and attack-path standing."""
    if observed_epoch is None:
        fresh, reason = False, ("the scan's completion time is not recorded, so what it "
                                "saw running cannot be dated")
    elif now - int(observed_epoch) > max_age_days * DAY:
        fresh = False
        reason = ("the latest scan completed %s, more than %d days ago"
                  % (_iso(observed_epoch), max_age_days))
    else:
        fresh, reason = True, ""
    if not graph_dict:
        return RuntimeView(account, observed_epoch, False,
                           "no scan graph is stored for this account", {}, has_graph=False)
    g = SecurityGraph.from_dict(dict(graph_dict))
    path_nodes = {n for p in (attack_paths or []) for n in (p.get("nodes") or [])}
    reach = (set(g.reachable("internet", aws_correlate.E_PATH, max_hops=MAX_HOPS))
             if g.node("internet") is not None else set())
    terminals = set(aws_correlate.crown_nodes(g))
    for k in ADMIN_KINDS:
        terminals |= {n["id"] for n in g.nodes(k)}
    cache: Dict[str, bool] = {}

    def to_terminal(nid: str) -> bool:
        if nid not in cache:
            fwd = g.reachable(nid, aws_correlate.E_PATH, max_hops=MAX_HOPS)
            cache[nid] = any(t in fwd for t in terminals)
        return cache[nid]

    by: Dict[str, Dict[str, Workload]] = defaultdict(dict)
    for e in g.edges("RUNS_IMAGE"):
        img, src = g.node(e["dst"]), g.node(e["src"])
        dig = image_digest(img)
        if not dig or not src:
            continue
        kind = src["kind"]
        running = kind in RUNNING_KINDS
        label = RUNNING_KINDS.get(kind) or DEFINITION_KINDS.get(kind) or (
            "%s (not known to be a running workload)" % kind)
        unproven = False
        if running and (e.get("props") or {}).get("digest_from_tag"):
            # The scanner resolved this digest from the image's TAG at scan time; the task
            # may have started before the tag moved. A tag never proves which image runs.
            running, unproven = False, True
            label = ("%s whose digest was resolved from its image tag at scan time (not "
                     "proof it runs this digest)" % RUNNING_KINDS[kind])
        on_path = src["id"] in path_nodes or (src["id"] in reach and to_terminal(src["id"]))
        repo = image_repository((img.get("props") or {}).get("repository") or img.get("id"))
        by[dig].setdefault(src["id"], Workload(account, src["id"], kind, running,
                                               bool(on_path), label, repo, unproven))
    return RuntimeView(account, observed_epoch, fresh, reason,
                       {d: tuple(sorted(ws.values(), key=lambda w: w.node_id))
                        for d, ws in by.items()})


# ── code findings: rows grouped by what they ARE ─────────────────────────────

_SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}


def code_findings(rows: Sequence[Mapping], sightings: Sequence[Mapping]) -> List[dict]:
    """Group stored SAST rows into code findings.

    A stored row is keyed by the graph node its document was owned onto, and a document
    posted without ``target_resource`` is owned onto a node derived from its FIRST result's
    path. The same weakness can therefore sit under two node ids in two scans, and judged
    row by row the older row would read as "fixed" while the code is unchanged. So a
    finding seen with a repository is ONE finding per (account, weakness, repository),
    whatever node its rows sit on; a row seen with no repository stays its own finding
    (nothing places it, so nothing can merge it).

    Returns ``[{key, account, weakness_id, repo, rows, sightings, row}]`` where ``row`` is
    the merged display row: the most recently reported row's fields, the highest severity,
    the earliest first ingest, every reporting engine, and every node id."""
    by_row: Dict[str, List[Mapping]] = defaultdict(list)
    for s in sightings:
        by_row[finding_key(s)].append(s)
    groups: Dict[str, dict] = {}
    for r in rows:
        acct, wid = r.get("account") or "", r.get("weakness_id") or ""
        ss = by_row.get(finding_key(r), [])
        repos = sorted({s["repo"] for s in ss if s.get("repo")})
        targets = ([("code:%s|%s|%s" % (acct, wid, repo), repo,
                     [s for s in ss if s.get("repo") == repo]) for repo in repos]
                   or [("row:" + finding_key(r), "", [])])
        for key, repo, mine in targets:
            g = groups.setdefault(key, {"key": key, "account": acct, "weakness_id": wid,
                                        "repo": repo, "rows": [], "sightings": []})
            g["rows"].append(r)
            g["sightings"].extend(mine)
    out = []
    for g in groups.values():
        rs = sorted(g["rows"], key=lambda r: (int(r.get("last_seen_epoch") or 0),
                                              r.get("node_id") or ""))
        lead = dict(rs[-1])
        sevs = [_sev(r) for r in rs if _sev(r)]
        lead["severity"] = min(sevs, key=lambda s: _SEV_ORDER.get(s, 9)) if sevs else ""
        firsts = [int(r["first_ingested_epoch"]) for r in rs if r.get("first_ingested_epoch")]
        lead["first_ingested_epoch"] = min(firsts) if firsts else None
        lead["sources"] = sorted({s for r in rs for s in (r.get("sources") or [])})
        lead["priority_score"] = max(int(r.get("priority_score") or 0) for r in rs)
        lead["on_attack_path"] = any(r.get("on_attack_path") for r in rs)
        lead["suppressed"] = all(r.get("suppressed") for r in rs)
        lead["node_ids"] = sorted({r.get("node_id") or "" for r in rs})
        out.append(dict(g, row=lead))
    out.sort(key=lambda g: g["key"])
    return out


# ── provenance ───────────────────────────────────────────────────────────────

def _short(commit: str) -> str:
    return (commit or "")[:12]


def provenance(findings: Sequence[Mapping], build_facts: Sequence[Mapping],
               views: Sequence[RuntimeView], *, unread_attestations: int = 0) -> Dict[str, dict]:
    """{finding key: provenance} for every code finding (``code_findings``).
    ``build_facts`` is ``cnapp_attest.facts(evaluated rows)``; ``views`` is every account
    in scope.

    ``unread_attestations`` is how many attestations in scope the caller did NOT pass (a
    read cap). Any of them may name another image built from the same commit, and that
    image may be running, so while it is non-zero nothing is "built, not seen running":
    such a finding stays ``unknown`` and says why. A tier an attestation RAISED stands."""
    unread = max(0, int(unread_attestations or 0))
    unread_note = ("; %d attestation(s) in scope were not read (the read cap), and one of "
                   "them may place it" % unread) if unread else ""
    builds: Dict[Tuple[str, str], List[Mapping]] = defaultdict(list)
    for f in build_facts:
        builds[(f["repo"], f["commit"])].append(f)
    runtime: Dict[str, List[Tuple[RuntimeView, Workload]]] = defaultdict(list)
    for v in views:
        for dig, ws in v.by_digest.items():
            runtime[dig].extend((v, w) for w in ws)
    all_fresh = bool(views) and all(v.fresh for v in views)
    unfresh = [v for v in views if not v.fresh]
    # A running workload whose digest NO attestation explains: an image index and its
    # per-platform manifests have different digests, and an attestation may name either,
    # so such a workload may be running the very build a finding traces to. By repository.
    attested = {f["digest"] for f in build_facts}
    unexplained: Dict[str, List[Tuple[str, Workload]]] = defaultdict(list)
    for dig, pairs in runtime.items():
        for v, w in pairs:
            if (v.fresh and w.kind in RUNNING_KINDS and w.repository
                    and (w.digest_unproven or dig not in attested)):
                unexplained[w.repository].append((dig, w))

    out: Dict[str, dict] = {}
    for fd in findings:
        key, ss = fd["key"], fd["sightings"]
        repos = sorted({s.get("repo") for s in ss if s.get("repo")})
        commits = sorted({(s["repo"], s["commit"]) for s in ss
                          if s.get("repo") and cnapp_attest.normalize_commit(s.get("commit"))})
        base = {"repos": repos, "commits": [{"repo": a, "commit": c} for a, c in commits],
                "builds": [], "workloads": [], "verified": None, "verified_tier": None}
        if not repos:
            out[key] = dict(base, tier=TIER_UNKNOWN, reason=NO_REPO)
            continue
        if not commits:
            out[key] = dict(base, tier=TIER_UNKNOWN,
                            reason="the scan of %s recorded no full commit id, so no build "
                                   "can be joined to it" % ", ".join(repos))
            continue
        facts = [f for c in commits for f in builds.get(c, [])]
        if not facts:
            out[key] = dict(base, tier=TIER_UNKNOWN, reason=(
                "no attestation names a build of %s at any of the %d commit(s) it was "
                "reported at (latest %s)%s" % (", ".join(repos), len(commits),
                                               _short(_latest_commit(ss)), unread_note)))
            continue
        digests: Dict[str, bool] = {}
        for f in facts:
            digests[f["digest"]] = digests.get(f["digest"], False) or bool(f["verified"])
        base["builds"] = [{"digest": d, "verified": v,
                           "attestations": sorted({str(f["attestation_id"]) for f in facts
                                                   if f["digest"] == d})}
                          for d, v in sorted(digests.items())]
        cands, stale, defs = [], [], []
        for d, ver in sorted(digests.items()):
            for v, w in runtime.get(d, []):
                rec = {"account": w.account, "node_id": w.node_id, "kind": w.kind,
                       "label": w.label, "running": w.running, "on_path": w.on_path,
                       "digest": d, "verified": ver, "fresh": v.fresh}
                if not w.running:
                    defs.append(rec)
                elif v.fresh:
                    cands.append((TIER_ON_PATH if w.on_path else TIER_RUNNING, rec))
                else:
                    stale.append((rec, v))
        base["workloads"] = ([c[1] for c in sorted(cands, key=lambda c: (
            TIER_RANK[c[0]], not c[1]["verified"], c[1]["account"], c[1]["node_id"]))]
            + [s[0] for s in stale] + defs)
        if cands:
            tier = min((c[0] for c in cands), key=TIER_RANK.get)
            vt = [c[0] for c in cands if c[1]["verified"]]
            vtier = min(vt, key=TIER_RANK.get) if vt else None
            rec = sorted((c for c in cands if c[0] == tier),
                         key=lambda c: not c[1]["verified"])[0][1]
            why = ("built into %s (%s), which %s %s in account %s runs%s"
                   % (rec["digest"][:19], "verified attestation" if rec["verified"]
                      else "UNVERIFIED attestation", rec["label"], rec["node_id"],
                      rec["account"], ", on an attack path" if tier == TIER_ON_PATH else ""))
            if vtier != tier:
                why += ("; verified evidence alone establishes only: %s"
                        % (TIER_LABEL[vtier] if vtier else "nothing"))
            out[key] = dict(base, tier=tier, verified=(vtier == tier), verified_tier=vtier,
                            reason=why)
            continue
        if stale:
            rec, v = stale[0]
            out[key] = dict(base, tier=TIER_UNKNOWN, reason=(
                "built into %s; last seen running (%s %s) in account %s, but %s, so whether "
                "it still runs is not established" % (rec["digest"][:19], rec["label"],
                                                       rec["node_id"], rec["account"],
                                                       v.reason)))
            continue
        verified_digests = sorted(d for d, ok in digests.items() if ok)
        if not verified_digests:
            why_unv = sorted({str(f.get("why") or "unverified") for f in facts})
            out[key] = dict(base, tier=TIER_UNKNOWN, verified=False, reason=(
                "built into %s per an UNVERIFIED attestation only (%s); an unverified claim "
                "never lowers a finding's rank" % (", ".join(d[:19] for d in sorted(digests)),
                                                    "; ".join(why_unv))))
            continue
        if not all_fresh:
            out[key] = dict(base, tier=TIER_UNKNOWN, verified=True, reason=(
                "built into %s (verified) and not seen running, but %d account(s) in scope "
                "were not observed within the bound (%s), so not running is not established"
                % (", ".join(d[:19] for d in verified_digests), len(unfresh),
                   "; ".join("%s: %s" % (v.account, v.reason) for v in unfresh))))
            continue
        built_repos = {image_repository(f.get("name")) for f in facts
                       if f["digest"] in verified_digests} - {""}
        doubt = [(r, d, w) for r in sorted(built_repos) for d, w in unexplained.get(r, [])]
        if doubt:
            r, d, w = doubt[0]
            out[key] = dict(base, tier=TIER_UNKNOWN, verified=True, reason=(
                "built into %s (verified) and not running by that digest, but %s %s in "
                "account %s runs %s of the same repository %s, which no attestation explains; "
                "an image index and its per-platform manifests carry different digests, so "
                "not running is not established"
                % (", ".join(d2[:19] for d2 in verified_digests), w.label, w.node_id,
                   w.account, "an unresolved digest" if w.digest_unproven else d[:19], r)))
            continue
        if unread:
            out[key] = dict(base, tier=TIER_UNKNOWN, verified=True, reason=(
                "built into %s (verified) and not seen running by that digest, but %d "
                "attestation(s) in scope were not read (the read cap); one of them may name "
                "another image built from the same commit, so not running is not established"
                % (", ".join(d[:19] for d in verified_digests), unread)))
            continue
        note = ""
        if defs:
            note = ("; %s %s references it, which is not proof that anything runs it"
                    % (defs[0]["label"], defs[0]["node_id"]))
        out[key] = dict(base, tier=TIER_BUILT, verified=True, verified_tier=TIER_BUILT,
                        reason=("built into %s (verified); no running workload in the %d "
                                "account(s) observed within the bound uses it%s"
                                % (", ".join(d[:19] for d in verified_digests), len(views),
                                   note)))
    return out


def _latest_commit(ss: Sequence[Mapping]) -> str:
    best = max((s for s in ss if cnapp_attest.normalize_commit(s.get("commit"))),
               key=lambda s: (int(s.get("last_epoch") or 0), s.get("commit") or ""),
               default=None)
    return (best or {}).get("commit") or ""


# ── the SLA ──────────────────────────────────────────────────────────────────

def code_sla(findings: Sequence[Mapping], scans: Sequence[Mapping], *, now: int,
             policy: Optional[aws_sla.SlaPolicy] = None,
             stream_max_age_days: int = STREAM_MAX_AGE_DAYS) -> Dict[str, dict]:
    """{finding key: {state (aws_sla.SlaState), first_seen_epoch, resolved_epoch,
    resolved_by, determined, coverage, gaps}} for every code finding. ``scans``:
    ``{account, repo, tool, ref, doc_id, last_epoch, complete}``.

    A finding seen in a repository is remediated when every engine that reported it has
    verified the fix on EVERY BRANCH it was seen on: a COMPLETE scan of that branch, after
    the last time it was reported there, that no longer reports it. The branch matters: a
    pull request that fixes a weakness is scanned clean while the default branch still
    holds it, and that clean scan says nothing about the default branch. A sighting with
    no branch recorded is cleared by a complete scan of any branch.

    A branch whose scans stopped (no complete scan within the bound: an abandoned pull
    request) is disregarded once another branch has verified the fix, and named in
    ``disregarded``; it never blocks forever and never clears anything. A branch still
    scanned within the bound that still reports it keeps the finding open. Nothing
    verified and nothing fresh still reporting it: not determined.

    ``resolved_by`` names the scans that verified the fix (engine, document, branch,
    epoch), so a clean scan is never an anonymous claim."""
    policy = policy or aws_sla.SlaPolicy()
    stream: Dict[Tuple[str, str, str], List[Tuple[int, bool, str, str]]] = defaultdict(list)
    for s in scans:
        if s.get("repo"):
            stream[(s.get("account") or "", s["repo"], str(s.get("tool") or ""))].append(
                (int(s.get("last_epoch") or 0), bool(s.get("complete")),
                 str(s.get("ref") or ""), str(s.get("doc_id") or "")))
    out: Dict[str, dict] = {}
    limit = stream_max_age_days * DAY
    for fd in findings:
        key, r, ss, repo = fd["key"], fd["row"], fd["sightings"], fd["repo"]
        acct = fd["account"]
        firsts = [int(s.get("first_epoch") or 0) for s in ss if s.get("first_epoch")]
        if r.get("first_ingested_epoch"):
            firsts.append(int(r["first_ingested_epoch"]))
        first = min(firsts) if firsts else int(now)
        resolved: Optional[int] = None
        resolved_by: List[dict] = []
        disregarded: List[str] = []
        gaps: List[Tuple[str, str]] = []
        if not repo:
            gaps.append((NO_REPO_SUBJECT, "no repository was recorded with the scan that "
                                          "reported it, so its remediation cannot be verified"))
        else:
            last_on: Dict[str, int] = {}
            for s in ss:
                ref = str(s.get("ref") or "")
                last_on[ref] = max(last_on.get(ref, 0), int(s.get("last_epoch") or 0))
            clears, ignored = [], set()
            for t in _tools(r):
                hist = stream.get((acct, repo, t), [])
                cleared, blocking, stale = [], [], []
                latest = None
                for ref, last in sorted(last_on.items()):
                    done = [h for h in hist if h[1] and (ref == "" or h[2] == ref)]
                    later = sorted((h for h in done if h[0] > last), key=lambda h: h[0])
                    lc = max((h[0] for h in done), default=None)
                    latest = lc if latest is None or (lc or 0) > latest else latest
                    fresh = lc is not None and now - lc <= limit
                    if later:
                        cleared.append(later[0])
                    elif fresh:
                        blocking.append(ref)
                    else:
                        stale.append(ref)
                if cleared and not blocking:
                    best = max(cleared, key=lambda h: h[0])
                    clears.append((t, best))
                    ignored.update(stale)
                else:
                    clears.append((t, None))
                    if not blocking:
                        where = ", ".join(x or "(no branch recorded)" for x in stale)
                        gaps.append((repo, "no complete %s scan of %s since %s (bound: %d "
                                     "days)" % (t or "engine", where, _iso(latest),
                                                stream_max_age_days)))
            if clears and all(c is not None for _t, c in clears):
                resolved = max(c[0] for _t, c in clears if c is not None)
                resolved_by = [{"tool": t, "epoch": c[0], "ref": c[2], "doc_id": c[3]}
                               for t, c in clears if c is not None]
                disregarded = sorted(x or "(no branch recorded)" for x in ignored)
                gaps = []
        st = aws_sla.evaluate({"finding_key": key, "severity": _sev(r),
                               "first_seen_epoch": first, "resolved_epoch": resolved},
                              int(now), policy)
        out[key] = {"state": st, "first_seen_epoch": first, "resolved_epoch": resolved,
                    "resolved_by": resolved_by, "disregarded_branches": disregarded,
                    "determined": resolved is not None or not gaps,
                    "coverage": "; ".join("%s: %s" % g for g in gaps), "gaps": gaps}
    return out


def _mttr_dict(rep: aws_sla.MttrReport) -> dict:
    return {"definition": rep.definition, "caveat": rep.caveat(),
            "total_closed": rep.total_closed, "total_open": rep.total_open,
            "excluded_no_policy": rep.excluded_no_policy,
            "bands": [{"severity": b.severity, "mean_days": b.mean_days,
                       "median_days": b.median_days, "closed": b.closed_count,
                       "open": b.open_count, "breached": b.breached_count,
                       "oldest_open_days": b.oldest_open_days} for b in rep.bands]}


def _state_dict(st: aws_sla.SlaState) -> dict:
    return {"state": st.state, "reason": st.reason, "due_epoch": st.due_epoch,
            "remaining_seconds": st.remaining_seconds, "pct_elapsed": st.pct_elapsed,
            "window_days": (None if st.window_seconds is None
                            else st.window_seconds // DAY)}


# ── KRAs ─────────────────────────────────────────────────────────────────────

def _grouped(reasons: Iterable[Tuple[str, str]]) -> Tuple[Tuple[str, str], ...]:
    """One reason per subject (a repository), with how many findings it covers: bounded by
    the number of repositories, never by the number of findings, and nothing dropped."""
    agg: Dict[Tuple[str, str], int] = defaultdict(int)
    for subj, why in reasons:
        agg[(subj, why)] += 1
    return tuple((s, "%s (%d finding%s)" % (w, n, "" if n == 1 else "s"))
                 for (s, w), n in sorted(agg.items()))


def code_kras(findings: Sequence[Mapping], sla: Mapping[str, dict],
              prov: Mapping[str, dict]) -> aws_kra.Scorecard:
    """CODE-A with its pair CODE-F / CODE-G, and CODE-B. A finding whose remediation could
    not be verified is NOT EVALUATED in CODE-A; an open one whose provenance is unknown, or
    rests on an unverified attestation only, is NOT EVALUATED in CODE-B.

    CODE-B counts the RUNNING build, not the source: a finding fixed in source whose
    vulnerable build still runs on an attack path is exposure until the fix is deployed,
    so it counts (verified) or is not evaluated (unverified). A fixed finding with no
    evidence its old build runs is not counted: the source no longer holds it."""
    states, gaps_crit, n_unknown = [], [], 0
    for fd in findings:
        rec = sla[fd["key"]]
        if rec["determined"]:
            states.append(rec["state"])
        elif _sev(fd["row"]) == "CRITICAL":
            n_unknown += 1
            gaps_crit.extend(rec["gaps"] or [(NO_REPO_SUBJECT, "not established")])
    rate = aws_sla.closure_rate(states, "CRITICAL")
    a, f, g = aws_kra.code_closure_kras(rate, not_evaluated=n_unknown,
                                        reasons=_grouped(gaps_crit))
    observed, unknown, why = 0, 0, []
    for fd in findings:
        k = fd["key"]
        if _sev(fd["row"]) not in ("CRITICAL", "HIGH"):
            continue
        p = prov[k]
        fixed = sla[k]["resolved_epoch"] is not None
        if fixed and p["tier"] != TIER_ON_PATH:
            continue
        subject = fd["repo"] or NO_REPO_SUBJECT
        if p["tier"] == TIER_ON_PATH and p.get("verified_tier") == TIER_ON_PATH:
            observed += 1
        elif p["tier"] == TIER_UNKNOWN:
            unknown += 1
            why.append((subject, "provenance unknown"))
        elif p["tier"] == TIER_ON_PATH:
            unknown += 1
            why.append((subject, "on an attack path per an unverified attestation only"))
    b = aws_kra.count(aws_kra.CODE_RUNNING_ON_PATH, observed=observed,
                      not_evaluated=unknown, reasons=_grouped(why))
    return aws_kra.Scorecard((a, f, g, b))


# ── the dashboard ────────────────────────────────────────────────────────────

def _age_bucket(days: float) -> str:
    for limit, label in AGE_BUCKETS:
        if limit is None or days <= limit:
            return label
    return AGE_BUCKETS[-1][1]


def assemble(rows: Sequence[Mapping], sightings: Sequence[Mapping],
             scans: Sequence[Mapping], attestations: Sequence[Mapping],
             views: Sequence[RuntimeView], *, now: int,
             policy: Optional[aws_sla.SlaPolicy] = None,
             stream_max_age_days: int = STREAM_MAX_AGE_DAYS,
             runtime_max_age_days: int = RUNTIME_MAX_AGE_DAYS,
             unread_attestations: int = 0) -> dict:
    """Everything the ASPM screen and report state, from the stored facts. ``attestations``
    are rows already judged by ``cnapp_attest.evaluate``; ``unread_attestations`` counts
    the ones in scope that were not passed (see ``provenance``). Lists come back whole;
    the hub caps them and declares the cap."""
    policy = policy or aws_sla.SlaPolicy()
    groups = code_findings(rows, sightings)
    facts = cnapp_attest.facts(attestations)
    prov = provenance(groups, facts, views, unread_attestations=unread_attestations)
    sla = code_sla(groups, scans, now=now, policy=policy,
                   stream_max_age_days=stream_max_age_days)

    findings: List[dict] = []
    for fd in groups:
        k, r = fd["key"], fd["row"]
        p, s = prov[k], sla[k]
        st: aws_sla.SlaState = s["state"]
        is_open = s["resolved_epoch"] is None
        age = max(0.0, (now - s["first_seen_epoch"]) / DAY)
        refs = sorted({x.get("ref") for x in fd["sightings"] if x.get("ref")})
        findings.append({
            "key": k, "account": fd["account"], "node_ids": r["node_ids"],
            "weakness_id": fd["weakness_id"], "rule_id": r.get("rule_id"),
            "rule_name": r.get("rule_name"), "severity": _sev(r) or None,
            "cwe": r.get("cwe"), "location": r.get("location"),
            "start_line": r.get("start_line"), "source_tool": r.get("source_tool"),
            "tools": _tools(r), "priority_score": r.get("priority_score") or 0,
            "priority_band": r.get("priority_band"), "suppressed": bool(r.get("suppressed")),
            "target_on_path": bool(r.get("on_attack_path")),
            "repos": p["repos"], "refs": refs, "commits": p["commits"],
            "status": "open" if is_open else "resolved",
            "first_seen_epoch": s["first_seen_epoch"], "resolved_epoch": s["resolved_epoch"],
            "age_days": round(age, 1), "sla": _state_dict(st),
            "remediation_verified": s["determined"], "coverage": s["coverage"],
            "resolved_by": s["resolved_by"], "disregarded_branches": s["disregarded_branches"],
            "tier": p["tier"], "tier_label": TIER_LABEL[p["tier"]],
            "verified": p["verified"], "verified_tier": p["verified_tier"],
            "tier_reason": p["reason"], "builds": p["builds"], "workloads": p["workloads"]})

    def rank_key(f):
        return (f["status"] != "open", TIER_RANK[f["tier"]], _SEV_RANK.get(f["severity"], 9),
                -(f["priority_score"] or 0), f["key"])
    findings.sort(key=rank_key)
    for i, f in enumerate(findings, 1):
        f["rank"] = i
    open_ = [f for f in findings if f["status"] == "open"]

    tiers = []
    for t in TIER_ORDER:
        mine = [f for f in open_ if f["tier"] == t]
        tiers.append({"tier": t, "label": TIER_LABEL[t], "open": len(mine),
                      "verified": sum(1 for f in mine if f["verified"] is True),
                      "unverified": sum(1 for f in mine if f["verified"] is False),
                      "no_attestation": sum(1 for f in mine if f["verified"] is None)})
    severity = {sv: sum(1 for f in open_ if f["severity"] == sv) for sv in SEVERITIES}
    severity["other"] = sum(1 for f in open_ if f["severity"] not in SEVERITIES)
    ages = {label: 0 for _l, label in AGE_BUCKETS}
    for f in open_:
        ages[_age_bucket(f["age_days"])] += 1

    # repositories: the scan ledger plus every repository a finding was seen in
    repo_rows: Dict[str, dict] = {}

    def repo(name: str) -> dict:
        return repo_rows.setdefault(name, {
            "repo": name, "accounts": set(), "tools": set(), "open": 0,
            "by_severity": {sv: 0 for sv in SEVERITIES},
            "by_tier": {t: 0 for t in TIER_ORDER}, "oldest_open_days": None,
            "last_scan_epoch": None, "last_complete_scan_epoch": None})
    for sc in scans:
        if not sc.get("repo"):
            continue
        rr = repo(sc["repo"])
        rr["accounts"].add(sc.get("account") or "")
        rr["tools"].add(str(sc.get("tool") or ""))
        e = int(sc.get("last_epoch") or 0)
        rr["last_scan_epoch"] = max(rr["last_scan_epoch"] or 0, e)
        if sc.get("complete"):
            rr["last_complete_scan_epoch"] = max(rr["last_complete_scan_epoch"] or 0, e)
    for f in open_:
        rr = repo((f["repos"] or [NO_REPO_SUBJECT])[0])
        rr["accounts"].add(f["account"] or "")
        rr["open"] += 1
        if f["severity"] in rr["by_severity"]:
            rr["by_severity"][f["severity"]] += 1
        rr["by_tier"][f["tier"]] += 1
        rr["oldest_open_days"] = max(rr["oldest_open_days"] or 0, f["age_days"])
    repos_out = []
    for name in sorted(repo_rows):
        rr = repo_rows[name]
        lc = rr["last_complete_scan_epoch"]
        fresh = bool(lc) and now - lc <= stream_max_age_days * DAY
        stale = "" if fresh else (
            "no repository was recorded, so these findings cannot be traced or verified "
            "remediated" if name == NO_REPO_SUBJECT else
            "no complete scan since %s; its open findings are not verified either way"
            % _iso(lc))
        repos_out.append(dict(rr, accounts=sorted(a for a in rr["accounts"] if a),
                              tools=sorted(t for t in rr["tools"] if t), fresh=fresh,
                              stale_reason=stale))

    states = [sla[f["key"]]["state"] for f in findings]
    mttr = aws_sla.mttr(states)
    determined = [sla[f["key"]]["state"] for f in findings if sla[f["key"]]["determined"]]
    closure = aws_sla.closure_rate(determined, "CRITICAL")
    by_state: Dict[str, int] = defaultdict(int)
    for f in findings:
        by_state[f["sla"]["state"]] += 1
    kras = code_kras(groups, sla, prov)

    joined = [f for f in open_ if f["builds"]]
    att_reasons: Dict[str, int] = defaultdict(int)
    for a in attestations:
        if a.get("status") != cnapp_attest.VERIFIED:
            att_reasons[str(a.get("reason") or "unverified")] += 1
    return {
        "generated_at_epoch": int(now),
        "bounds": {"runtime_max_age_days": runtime_max_age_days,
                   "stream_max_age_days": stream_max_age_days},
        "counts": {"findings": len(findings), "open": len(open_),
                   "resolved": len(findings) - len(open_),
                   "suppressed_included": sum(1 for f in findings if f["suppressed"])},
        "tiers": tiers, "severity": severity,
        "age": [{"bucket": label, "open": ages[label]} for _l, label in AGE_BUCKETS],
        "repos": repos_out,
        "findings": findings,
        "fixed_but_running": [f["key"] for f in findings if f["status"] == "resolved"
                              and f["tier"] in (TIER_ON_PATH, TIER_RUNNING)],
        "joins": {
            "open_with_build": len(joined),
            "verified": sum(1 for f in joined if f["verified"] is True),
            "unverified": sum(1 for f in joined if f["verified"] is False),
            "unplaced": sum(1 for f in joined if f["verified"] is None),
            "statement": ("A tier marked verified rests on an attestation whose signature a "
                          "configured key verified and whose key is trusted for that "
                          "repository and builder. An unverified one can raise a finding's "
                          "tier and never lower it."),
        },
        "attestations": {"total": len(attestations),
                         "stored": len(attestations) + max(0, int(unread_attestations or 0)),
                         "truncated": bool(unread_attestations),
                         "verified": sum(1 for a in attestations
                                         if a.get("status") == cnapp_attest.VERIFIED),
                         "unverified": sum(1 for a in attestations
                                           if a.get("status") != cnapp_attest.VERIFIED),
                         "unverified_reasons": [{"reason": k, "count": v}
                                                for k, v in sorted(att_reasons.items())]},
        "runtime": [v.to_dict() for v in views],
        "sla": {"policy_days": dict(sorted(policy.days.items())),
                "by_state": dict(sorted(by_state.items())),
                "at_risk": len(aws_sla.at_risk(states)),
                "breached": len(aws_sla.breached(states)),
                "mttr": _mttr_dict(mttr), "closure": closure.to_dict(),
                "not_verified": sum(1 for f in findings if not f["remediation_verified"]),
                "rule": ("Remediated means a later complete scan of the same repository by "
                         "every engine that reported the finding no longer reports it. A "
                         "repository that stopped being scanned has remediated nothing.")},
        "kra": kras.to_dict(),
    }
