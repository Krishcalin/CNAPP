#!/usr/bin/env python3
"""cnapp_openapi.py — OpenAPI 3.x / Swagger 2.0 ingest and spec posture (parity plan P6.2).

An operator posts the spec of an API they run through the existing ingest route; it lands
in a lane of its own, beside SARIF, CycloneDX and SPDX. This module does three things
with it, all pure:

  1. **Parse it, defensively.** A spec is customer-supplied JSON of any size and shape. It
     is measured before anything else is done with it (``MAX_NODES``, ``MAX_CHARS``,
     ``MAX_DEPTH``) and refused whole when it is over, rather than half-read. ``$ref``s
     inside the document are followed with a cycle guard and a depth bound; a ``$ref`` to
     another document is NEVER fetched: it is recorded as a gap, and what it would have
     said stays unknown. Nothing here touches the network.
  2. **Reduce it** to what posture needs (operations, their effective security, deprecated
     flags, query parameter names, servers, schemes). The reduced form is what the hub
     stores, so a later scan can re-bind and re-judge it without the original document.
  3. **Bind and judge it.** The spec is bound to an API inventory entry by its servers'
     hosts and base paths (``cnapp_api_inventory.match_servers``), never by name and never
     by a guess between two candidates. Its posture is then judged with what the binding
     establishes: an operation with no security requirement is HIGH on a public API, LOW
     on a private one, and MEDIUM with the reason when the exposure is not established.

THE RULES (``RULES``)
---------------------
  OAS-01  an operation needs no security requirement (none, or an empty ``{}`` alternative)
  OAS-02  a security scheme is declared and applied to no operation
  OAS-03  an operation authenticates with an API key carried in the query string
  OAS-04  a sensitive parameter (password, token, card number, SSN ...) is in a query string
  OAS-05  a deprecated operation is still routed by the bound API
  OAS-06  a server is served over plain HTTP
  OAS-07  the spec requires authentication on an operation the bound API serves without any

OAS-05 and OAS-07 need the deployed routes, so they are judged only against a bound entry
whose routes were read; otherwise OAS-05 is reported as not established and OAS-07 is not
evaluated.

Route matching treats the spec's paths as relative to the API (a stage or a custom-domain
base path in the server URL is not part of the route), and a templated segment matches any
templated segment. A server URL with a further prefix beyond the mapped base path is not
modelled.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import unquote, urlsplit

from engine import cnapp_api_inventory as INV

#: Refuse a spec with more JSON nodes than this (objects, arrays and scalars together).
MAX_NODES = 200_000
#: Refuse a spec whose strings and keys hold more characters than this.
MAX_CHARS = 8_000_000
#: Refuse a spec nested deeper than this.
MAX_DEPTH = 64
#: Operations kept in the reduced form; the total is kept beside them.
MAX_OPERATIONS = 5000
#: ``$ref`` hops followed for one reference before it is called a cycle.
MAX_REF_HOPS = 32
#: Operations a posture row names inline; the count always travels with them.
ROW_CAP = 25

HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")

RULES: Dict[str, Tuple[str, str]] = {
    "OAS-01": ("HIGH", "Operations that require no authentication"),
    "OAS-02": ("LOW", "Security schemes declared but applied to no operation"),
    "OAS-03": ("MEDIUM", "API key carried in the query string"),
    "OAS-04": ("MEDIUM", "Sensitive parameters in query strings"),
    "OAS-05": ("MEDIUM", "Deprecated operations still routed"),
    "OAS-06": ("MEDIUM", "Servers reached over plain HTTP"),
    "OAS-07": ("HIGH", "Spec requires authentication the deployed route does not enforce"),
}


class SpecError(ValueError):
    """The document is not a spec this module will read (not OpenAPI / Swagger, or over a
    size bound). Raised before anything is stored."""


def sniff(doc) -> Optional[str]:
    """``"openapi"`` for an OpenAPI 3.x document, ``"swagger"`` for Swagger 2.0."""
    if not isinstance(doc, dict):
        return None
    v = doc.get("openapi")
    if isinstance(v, str) and v.strip().startswith("3."):
        return "openapi"
    if str(doc.get("swagger") or "").strip() == "2.0":
        return "swagger"
    return None


# ── size bounds, measured before the spec is read ─────────────────────────────
def measure(doc) -> Tuple[int, int, int]:
    """(nodes, characters, depth), stopping as soon as any bound is passed. Iterative, so a
    deeply nested document cannot exhaust the interpreter's stack while being measured."""
    nodes = chars = depth = 0
    stack: List[Tuple[object, int]] = [(doc, 1)]
    while stack:
        node, d = stack.pop()
        nodes += 1
        depth = max(depth, d)
        if nodes > MAX_NODES or chars > MAX_CHARS or depth > MAX_DEPTH:
            break
        if isinstance(node, (dict, list)) and nodes + len(stack) + len(node) > MAX_NODES:
            nodes = MAX_NODES + 1             # a container this wide is over before it is walked
            break
        if isinstance(node, dict):
            for k, v in node.items():
                chars += len(str(k))
                stack.append((v, d + 1))
        elif isinstance(node, list):
            stack.extend((v, d + 1) for v in node)
        elif isinstance(node, str):
            chars += len(node)
    return nodes, chars, depth


def _check_size(doc) -> None:
    nodes, chars, depth = measure(doc)
    if nodes > MAX_NODES:
        raise SpecError(f"the spec has more than {MAX_NODES} JSON nodes; it is refused whole "
                        "rather than read in part")
    if chars > MAX_CHARS:
        raise SpecError(f"the spec holds more than {MAX_CHARS} characters; it is refused whole "
                        "rather than read in part")
    if depth > MAX_DEPTH:
        raise SpecError(f"the spec is nested more than {MAX_DEPTH} levels deep; it is refused")


# ── $ref resolution: internal only, cycle-guarded ─────────────────────────────
def _pointer(doc, pointer: str):
    node = doc
    if pointer in ("", "/"):
        return node
    for raw in pointer.lstrip("/").split("/"):
        tok = unquote(raw).replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and tok in node:
            node = node[tok]
        elif isinstance(node, list) and tok.isdigit() and int(tok) < len(node):
            node = node[int(tok)]
        else:
            return None
    return node


class _Refs:
    def __init__(self, doc):
        self.doc = doc
        self.gaps: Set[str] = set()

    def resolve(self, node):
        """``node`` with its ``$ref`` chain followed, or None when the chain leaves the
        document, loops, or points at nothing (each recorded as a gap)."""
        hops: List[str] = []
        while isinstance(node, dict) and "$ref" in node:
            ref = node.get("$ref")
            if not isinstance(ref, str):
                self.gaps.add("a $ref that is not a string was ignored")
                return None
            if not ref.startswith("#"):
                self.gaps.add(f"external $ref {ref[:160]} is not fetched; what it defines "
                              "is not established")
                return None
            if ref in hops or len(hops) >= MAX_REF_HOPS:
                self.gaps.add(f"$ref cycle through {ref[:160]} was not followed")
                return None
            hops.append(ref)
            node = _pointer(self.doc, ref[1:])
            if node is None:
                self.gaps.add(f"$ref {ref[:160]} points at nothing in the spec")
                return None
        return node


# ── sensitive parameter names ─────────────────────────────────────────────────
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
#: A name containing any of these words is sensitive wherever it sits.
_SENSITIVE_WORDS = {"password", "passwd", "pwd", "passphrase", "passcode", "secret", "ssn",
                    "cvv", "cvc", "cvv2", "apikey", "jwt", "bearer", "credential",
                    "credentials", "pan"}
#: Adjacent word pairs that are sensitive together.
_SENSITIVE_PAIRS = {("api", "key"), ("access", "token"), ("refresh", "token"),
                    ("id", "token"), ("auth", "token"), ("session", "token"),
                    ("security", "token"), ("client", "secret"), ("card", "number"),
                    ("credit", "card"), ("debit", "card"), ("card", "no"), ("cc", "number"),
                    ("social", "security"), ("private", "key"), ("session", "id"),
                    ("auth", "code"), ("otp", "code")}
#: A bare ``token`` / ``key`` / ``auth`` is sensitive unless it is a pagination or sort
#: handle: ``page_token``, ``nextToken``, ``sort_key`` carry no secret.
_HANDLE_WORDS = {"page", "next", "continuation", "sync", "cursor", "pagination", "sort",
                 "partition", "range", "idempotency", "start", "last", "prev", "previous",
                 "resume", "marker"}
_BARE = {"token", "auth", "authorization", "otp", "pin"}


def _words(name: str) -> List[str]:
    out: List[str] = []
    for chunk in re.split(r"[^A-Za-z0-9]+", str(name or "")):
        out += [w.lower() for w in _WORDS.findall(chunk)]
    return out


def sensitive_name(name: str) -> bool:
    """Whether a parameter NAME says it carries a credential or a personal identifier.
    Pagination and sort handles (``nextToken``, ``page_token``, ``sortKey``) are not."""
    w = _words(name)
    if not w:
        return False
    if any(x in _SENSITIVE_WORDS for x in w):
        return True
    if any(p in _SENSITIVE_PAIRS for p in zip(w, w[1:])):
        return True
    if any(x in _BARE for x in w) and not any(x in _HANDLE_WORDS for x in w):
        return True
    return False


# ── the parsed spec ───────────────────────────────────────────────────────────
@dataclass
class Spec:
    format: str
    title: str
    version: str
    servers: List[dict] = field(default_factory=list)
    schemes: Dict[str, dict] = field(default_factory=dict)
    operations: List[dict] = field(default_factory=list)
    operations_total: int = 0
    gaps: List[str] = field(default_factory=list)
    applied: Set[str] = field(default_factory=set)

    def reduced(self) -> dict:
        """The JSON-able form the hub stores and re-judges after every scan."""
        applied = sorted(self.applied)
        return {"format": self.format, "title": self.title, "version": self.version,
                "servers": list(self.servers), "schemes": dict(self.schemes),
                "applied_schemes": applied,
                "operations": list(self.operations),
                "operations_total": self.operations_total,
                "operations_truncated": self.operations_total > len(self.operations),
                "gaps": sorted(self.gaps)}


def _text(v, cap: int = 200) -> str:
    return str(v or "")[:cap] if isinstance(v, (str, int, float)) else ""


def _substitute(url: str, variables) -> str:
    def sub(m):
        var = (variables or {}).get(m.group(1)) if isinstance(variables, dict) else None
        default = var.get("default") if isinstance(var, dict) else None
        return str(default) if isinstance(default, (str, int)) else m.group(0)
    return re.sub(r"\{([^{}]+)\}", sub, url)


def _server(url: str, *, raw: str = "") -> dict:
    parts = urlsplit(url) if url else None
    scheme = (parts.scheme or "").lower() if parts else ""
    host = INV.norm_host(parts.netloc) if parts and parts.netloc else ""
    path = INV.norm_base_path(parts.path) if parts else ""
    return {"url": (raw or url)[:300], "scheme": scheme, "host": host, "base_path": path}


def _oas3_servers(node, refs: _Refs, gaps: Set[str]) -> List[dict]:
    out = []
    for s in node if isinstance(node, list) else []:
        s = refs.resolve(s)
        if not isinstance(s, dict) or not isinstance(s.get("url"), str):
            continue
        raw = s["url"].strip()
        url = _substitute(raw, s.get("variables"))
        sv = _server(url, raw=raw)
        if "{" in url:
            gaps.add(f"server {raw[:160]} keeps a variable with no default; its host is not "
                     "established")
            sv["host"] = ""
        elif not sv["host"]:
            gaps.add(f"server {raw[:160]} is relative; it names no host")
        out.append(sv)
    return out


def _swagger_servers(doc, gaps: Set[str]) -> List[dict]:
    host = doc.get("host")
    base = doc.get("basePath") or ""
    schemes = [str(s).lower() for s in doc.get("schemes") or [] if isinstance(s, str)]
    if not isinstance(host, str) or not host.strip():
        gaps.add("the spec states no host, so there is no server to bind it by")
        return []
    if not schemes:
        gaps.add("the spec states no scheme; whether it is served over HTTPS is not "
                 "established")
        return [{"url": f"//{host}{base}"[:300], "scheme": "", "host": INV.norm_host(host),
                 "base_path": INV.norm_base_path(base)}]
    return [{"url": f"{s}://{host}{base}"[:300], "scheme": s, "host": INV.norm_host(host),
             "base_path": INV.norm_base_path(base)} for s in schemes]


def _scheme_entry(s: Mapping) -> dict:
    return {"type": _text(s.get("type"), 40), "in": _text(s.get("in"), 40),
            "name": _text(s.get("name"), 80), "scheme": _text(s.get("scheme"), 40)}


def _requirements(node) -> Optional[List[Dict[str, object]]]:
    """A security requirement list, or None when the node is not one."""
    if not isinstance(node, list):
        return None
    return [r for r in node if isinstance(r, dict)]


def _auth_of(reqs: List[dict], declared: Mapping[str, dict]) -> Tuple[str, List[str]]:
    """("none" | "optional" | "required" | "undefined", schemes used)."""
    if not reqs:
        return "none", []
    used = sorted({str(k) for r in reqs for k in r})
    if any(not r for r in reqs):
        return "optional", used
    if any(str(k) not in declared for r in reqs for k in r):
        return "undefined", used
    return "required", used


def _params(items, refs: _Refs) -> Dict[Tuple[str, str], dict]:
    out = {}
    for p in items if isinstance(items, list) else []:
        p = refs.resolve(p)
        if isinstance(p, dict) and isinstance(p.get("name"), str):
            out[(p["name"], str(p.get("in") or ""))] = p
    return out


def parse(doc) -> Spec:
    """A size-checked, reference-resolved reading of ``doc``. Raises ``SpecError``."""
    fmt = sniff(doc)
    if fmt is None:
        raise SpecError("not an OpenAPI 3.x or Swagger 2.0 document")
    _check_size(doc)
    refs = _Refs(doc)
    gaps: Set[str] = set()
    info = refs.resolve(doc.get("info")) or {}
    version = doc.get("openapi") if fmt == "openapi" else "2.0"
    spec = Spec(format=f"{fmt}-{_text(version, 20)}", title=_text(info.get("title")),
                version=_text(info.get("version"), 60))
    if fmt == "openapi":
        raw_schemes = refs.resolve((doc.get("components") or {}).get("securitySchemes")
                                   if isinstance(doc.get("components"), dict) else None) or {}
        spec.servers = _oas3_servers(doc.get("servers"), refs, gaps)
    else:
        raw_schemes = refs.resolve(doc.get("securityDefinitions")) or {}
        spec.servers = _swagger_servers(doc, gaps)
    if isinstance(raw_schemes, dict):
        for name, s in raw_schemes.items():
            s = refs.resolve(s)
            if isinstance(s, dict):
                spec.schemes[str(name)[:120]] = _scheme_entry(s)
    global_reqs = _requirements(doc.get("security"))
    paths = refs.resolve(doc.get("paths"))
    ops: List[dict] = []
    total = 0
    for path, item in (paths.items() if isinstance(paths, dict) else ()):
        if not isinstance(path, str) or not path.startswith("/"):
            continue                                  # x- extensions and malformed keys
        item = refs.resolve(item)
        if not isinstance(item, dict):
            continue
        path_params = _params(item.get("parameters"), refs)
        if fmt == "openapi" and item.get("servers"):
            spec.servers += _oas3_servers(item.get("servers"), refs, gaps)
        for method in HTTP_METHODS:
            op = refs.resolve(item.get(method))
            if not isinstance(op, dict):
                continue
            total += 1
            reqs = _requirements(op.get("security")) if "security" in op else global_reqs
            auth, used = _auth_of(reqs or [], spec.schemes)
            # Every operation counts toward what a scheme protects, judged or not: a scheme
            # applied only past the cap is not "declared but applied to nothing".
            spec.applied.update(used)
            if len(ops) >= MAX_OPERATIONS:
                continue
            params = dict(path_params)
            params.update(_params(op.get("parameters"), refs))
            query = sorted({n for (n, where) in params if where == "query"})
            key_query = [s for s in used if spec.schemes.get(s, {}).get("type") == "apiKey"
                         and spec.schemes[s].get("in") == "query"]
            if fmt == "openapi" and op.get("servers"):
                spec.servers += _oas3_servers(op.get("servers"), refs, gaps)
            ops.append({"method": method.upper(), "path": path[:300],
                        "operation_id": _text(op.get("operationId"), 120),
                        "deprecated": op.get("deprecated") is True,
                        "auth": auth, "schemes": used,
                        "sensitive_query": [n[:80] for n in query if sensitive_name(n)],
                        "api_key_query": sorted(key_query)})
    spec.operations = ops
    spec.operations_total = total
    if total > len(ops):
        gaps.add(f"the spec has {total} operations; the first {MAX_OPERATIONS} were judged")
    if any(op["auth"] == "undefined" for op in ops):
        gaps.add("an operation names a security scheme the spec does not declare")
    seen, servers = set(), []
    for s in spec.servers:
        key = (s["scheme"], s["host"], s["base_path"])
        if key not in seen:
            seen.add(key)
            servers.append(s)
    spec.servers = servers
    spec.gaps = sorted(gaps | refs.gaps)
    return spec


# ── binding ───────────────────────────────────────────────────────────────────
def bind(reduced: Mapping, entries: Sequence[Mapping],
         target: Optional[str] = None) -> dict:
    """Which inventory entry this spec describes.

    ``target`` is the operator's own statement (the ingest route's ``target_resource``):
    it binds when it names an entry, and the spec's hosts disagreeing is noted, not
    overruled. Without it the servers decide, through ``match_servers``."""
    if target:
        hit = next((e for e in entries
                    if target in (e["entry_id"], e.get("graph_node"))), None)
        if hit is None:
            return {"status": "unmatched", "entry_id": None, "candidates": [],
                    "notes": [f"target_resource {target[:160]} names no API in the latest "
                              "scan's inventory"]}
        hosts = {h["host"] for h in hit.get("hosts") or ()}
        notes = []
        if not any(s["host"] in hosts for s in reduced.get("servers") or ()):
            notes.append("bound by target_resource; none of the spec's servers names a host "
                         "this API serves")
        return {"status": "operator", "entry_id": hit["entry_id"],
                "candidates": [hit["entry_id"]], "notes": notes}
    servers = [(s["host"], s["base_path"]) for s in reduced.get("servers") or () if s["host"]]
    if not servers and reduced.get("servers"):
        return {"status": "unmatched", "entry_id": None, "candidates": [],
                "notes": ["no server in the spec names a usable host"]}
    return INV.match_servers(servers, entries)


# ── route matching ────────────────────────────────────────────────────────────
def _segments(path: str) -> List[str]:
    return [s for s in str(path or "").split("/") if s]


def route_matches(method: str, path: str, route_key: str) -> bool:
    """Whether a deployed route (``"GET /pets/{id}"``, ``"ANY /{proxy+}"``, ``"$default"``)
    serves the spec operation ``method path``."""
    rk = str(route_key or "").strip()
    if rk == "$default":
        return True
    if " " not in rk:
        return False
    rmethod, rpath = rk.split(" ", 1)
    if rmethod.upper() not in ("ANY", "*", method.upper()):
        return False
    want, have = _segments(path), _segments(rpath)
    for i, seg in enumerate(have):
        if seg.startswith("{") and seg.endswith("+}"):
            return len(want) > i                       # greedy: one or more segments
        if i >= len(want):
            return False
        w = want[i]
        if seg.startswith("{") and seg.endswith("}"):
            if not w:
                return False
            continue
        if w.startswith("{") and w.endswith("}"):
            return False                               # a literal route is not a template
        if seg != w:
            return False
    return len(want) == len(have)


def _routed(op: Mapping, keys: Sequence[str]) -> bool:
    return any(route_matches(op["method"], op["path"], k) for k in keys)


# ── posture ───────────────────────────────────────────────────────────────────
_LOOPBACK = ("localhost", "127.", "[::1]", "::1", "0.0.0.0")


def _loopback(host: str) -> bool:
    h = str(host or "")
    return h.startswith(_LOOPBACK) or h.endswith(".localhost") or h.endswith(".local")


def _label(op: Mapping) -> str:
    return f"{op['method']} {op['path']}"


def _row(rule: str, ops_or_items: Sequence[str], *, status: str = "FAIL",
         severity: Optional[str] = None, detail: str = "") -> dict:
    sev, title = RULES[rule]
    items = INV.capped_list(ops_or_items, ROW_CAP)
    return {"rule": rule, "status": status, "severity": severity or sev, "title": title,
            "count": items["total"], "items": items["items"],
            "truncated": items["truncated"], "detail": detail}


def evaluate(reduced: Mapping, entry: Optional[Mapping]) -> List[dict]:
    """The spec's posture rows, judged against the inventory entry it is bound to (or
    None). A rule with nothing to report emits no row."""
    ops = list(reduced.get("operations") or ())
    rows: List[dict] = []
    exposure = (entry or {}).get("exposure")

    open_ops = [_label(o) for o in ops if o["auth"] in ("none", "optional")]
    if open_ops:
        if exposure == "public":
            sev, why = "HIGH", "the API it is bound to is reachable from the internet"
        elif exposure == "private":
            sev, why = "LOW", "the API it is bound to is not reachable from the internet"
        else:
            sev, why = "MEDIUM", ("whether the API is reachable from the internet is not "
                                  "established (" + ("the spec is not bound to an API"
                                                     if entry is None else
                                                     "its exposure is not established") + ")")
        optional = sum(1 for o in ops if o["auth"] == "optional")
        rows.append(_row("OAS-01", open_ops, severity=sev, detail=(
            f"{len(open_ops)} operation(s) accept a caller with no credential"
            + (f" ({optional} offer an empty {{}} alternative to their schemes)" if optional
               else "") + f"; {why}.")))

    applied = set(reduced.get("applied_schemes") or ())
    unused = sorted(set(reduced.get("schemes") or {}) - applied)
    if unused:
        rows.append(_row("OAS-02", unused, detail=(
            "declared in the spec and named by no operation's security requirement, so "
            "they protect nothing; check the operations that were meant to use them")))

    keyq = [f"{_label(o)} ({', '.join(o['api_key_query'])})" for o in ops if o["api_key_query"]]
    if keyq:
        rows.append(_row("OAS-03", keyq, detail=(
            "an API key in the query string is written to access logs, proxy logs and "
            "browser history, and is sent in Referer headers")))

    sens = [f"{_label(o)} ({', '.join(o['sensitive_query'])})" for o in ops if o["sensitive_query"]]
    if sens:
        rows.append(_row("OAS-04", sens, detail=(
            "values in a query string are logged by gateways, load balancers and proxies "
            "and kept in browser history; send them in a header or the request body")))

    deprecated = [o for o in ops if o["deprecated"]]
    routes = (entry or {}).get("routes")
    if deprecated:
        if routes is not None and not routes.get("truncated"):
            still = [_label(o) for o in deprecated if _routed(o, routes.get("items") or ())]
            if still:
                rows.append(_row("OAS-05", still, detail=(
                    "the spec marks them deprecated and the API still routes them, so "
                    "callers can keep using an interface its owners have retired")))
        else:
            why = ("the spec is not bound to an API" if entry is None
                   else "the API's routes were not read" if routes is None
                   else "the API has more routes than the inventory carries")
            rows.append(_row("OAS-05", [_label(o) for o in deprecated], status="WARN",
                             severity="LOW", detail=(
                                 f"{len(deprecated)} operation(s) are deprecated; whether the "
                                 f"API still routes them is not established ({why})")))

    plain = sorted({s["url"] for s in reduced.get("servers") or ()
                    if s.get("scheme") in ("http", "ws") and s.get("host")
                    and not _loopback(s["host"])})
    if plain:
        rows.append(_row("OAS-06", plain, detail=(
            "requests and any credentials in them travel unencrypted to these servers")))

    unauth = (entry or {}).get("unauthenticated_routes")
    if entry is not None and unauth is not None:
        keys = unauth.get("items") or ()
        drift = [_label(o) for o in ops if o["auth"] == "required" and _routed(o, keys)]
        if drift:
            rows.append(_row("OAS-07", drift, detail=(
                "the spec says these operations need a credential and the deployed API "
                "serves them to anonymous callers; the spec is not what is enforced")))
    return rows


def judge(reduced: Mapping, entries: Sequence[Mapping], target: Optional[str] = None) -> dict:
    """Bind, then evaluate. What the hub stores is ``reduced``; this runs on every read, so
    a spec ingested before its API was scanned is bound by the scan that finds it."""
    binding = bind(reduced, entries, target)
    entry = next((e for e in entries if e["entry_id"] == binding.get("entry_id")), None)
    rows = evaluate(reduced, entry)
    return {"binding": binding, "findings": rows,
            "exposure": (entry or {}).get("exposure"),
            "gaps": list(reduced.get("gaps") or ())}
