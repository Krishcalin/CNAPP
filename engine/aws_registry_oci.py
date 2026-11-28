#!/usr/bin/env python3
"""aws_registry_oci.py — Docker Registry v2 (OCI) pull adapter for NON-AWS registries.

The agentless side-scan already speaks OCI for ECR; this generalizes the PULL half to registries
that speak the standard Docker Registry v2 HTTP API — GitHub GHCR, Docker Hub, Harbor, Azure ACR,
and (P0.7) Google Artifact Registry, Quay, JFrog Artifactory, Sonatype Nexus and Mirantis MSR/DTR —
via the Bearer-realm token dance. Everything downstream of "here are the layer bytes" is REUSED
unchanged (``aws_registry_sbom.scan_pulled_layers`` → rootfs → OSV/secrets → CycloneDX snapshot →
diff/license/VEX), so ``aws_correlate`` stays byte-frozen and the fail-closed contract can't diverge.

PURE: every network call goes through INJECTED seams — ``request`` (aws_layer_fetch.registry_request:
token + manifest + listings, returns status/headers/body, no raise on 4xx) and ``blob_get``
(aws_layer_fetch.registry_blob_get: layer blobs, byte-capped, SSRF-guarded redirect) — so the whole
token-dance + manifest + layer-pull is mock-testable up to the network boundary. NO hardcoded
registry host: the registry host is operator-config, the auth realm host is read at runtime from the
``WWW-Authenticate`` challenge — or, for the named kinds, PINNED to hosts the configuration names
(``realm_hosts``), so a credential is never sent to a realm nobody named.

Google Artifact Registry needs no client-side signing: ``docker login -u _json_key`` sends the
service-account key as the Basic password to the registry's own token realm, which mints the
Bearer — the same dance. (P0.7 corrected the earlier "needs RS256 signing" deferral.)

P0.7 also adds an optional ``api_base`` path before ``/v2/`` (Artifactory's
``/artifactory/api/docker/<key>``, Nexus's ``/repository/<name>``), ``/v2/_catalog`` discovery
(:func:`enumerate_catalog`) and paged, validated tag listing (:func:`list_tags_checked`). Both
return a :class:`Listing` whose ``gap`` says why it is incomplete: a refused, missing, truncated
or empty catalog is never an empty clean list.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlencode, urlparse

from engine import aws_registry_sbom
from engine.aws_sidescan_image import (ImageFetchUnavailable, _CONFIG_TYPES, _MANIFEST_LIST_TYPES,
                                _MANIFEST_TYPES, _SKIP_LAYER_TYPES, _select_child_digest)

_DOCKERHUB_HOST = "registry-1.docker.io"


class RegistryAuthError(Exception):
    """The Registry v2 token dance failed (bad creds / unexpected challenge). Never a false-clean."""


# ── image-reference parsing ───────────────────────────────────────────────────
def parse_ref(ref: str) -> Tuple[str, str, str]:
    """``[host[:port]/]repository[:tag|@digest]`` → ``(host, repository, reference)``. A first
    segment containing ``.``/``:``/``localhost`` is the registry host; otherwise Docker Hub is
    assumed and a single-name repo is namespaced under ``library/``. Default reference ``latest``."""
    s = (ref or "").strip()
    if "://" in s:
        s = s.split("://", 1)[1]
    reference = "latest"
    if "@" in s:                                       # digest pin
        s, reference = s.rsplit("@", 1)
    elif ":" in s.rsplit("/", 1)[-1]:                  # a tag colon lives in the LAST path segment
        s, reference = s.rsplit(":", 1)
    first = s.split("/", 1)[0]
    if "/" in s and ("." in first or ":" in first or first == "localhost"):
        host, repo = s.split("/", 1)
    else:
        host, repo = _DOCKERHUB_HOST, s
        if "/" not in repo:
            repo = "library/" + repo                   # docker official images
    return host.lower(), repo, reference


# ── names and paths that come back from a registry ─────────────────────────────
# A catalog or tag list is served by the registry, so every name is checked before it goes into
# a URL: no traversal segment, no query / fragment / userinfo character, no empty segment.
_REPO_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,254}")
_TAG_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")         # the distribution spec's tag
_API_BASE_RE = re.compile(r"(?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,127}){1,8}")


def valid_repository(name) -> bool:
    """A repository path safe to put after ``/v2/``: alphanumerics and ``._-`` in ``/``-separated
    segments, none empty, ``.`` or ``..``, at most 255 characters."""
    if not isinstance(name, str) or not _REPO_RE.fullmatch(name):
        return False
    return all(seg and seg not in (".", "..") for seg in name.split("/"))


def valid_tag(tag) -> bool:
    """A tag as the distribution spec defines it (``[A-Za-z0-9_][A-Za-z0-9._-]{0,127}``)."""
    return isinstance(tag, str) and bool(_TAG_RE.fullmatch(tag))


def valid_api_base(api_base) -> bool:
    return api_base == "" or (isinstance(api_base, str) and bool(_API_BASE_RE.fullmatch(api_base)))


def _base(api_base: str) -> str:
    """The path before ``/v2/`` (``""`` for a registry at the host root). Validated here as well
    as at the config boundary, because it is spliced into every URL this module builds."""
    if not valid_api_base(api_base or ""):
        raise RegistryAuthError("api_base must be /segment[/segment...] (no traversal, query or space)")
    return api_base or ""


# ── the Bearer-realm token dance ───────────────────────────────────────────────
def _parse_challenge(header: str) -> Optional[Dict[str, str]]:
    if not header or not header.strip().lower().startswith("bearer "):
        return None
    return {m.group(1).lower(): m.group(2) for m in re.finditer(r'(\w+)="([^"]*)"', header)}


def obtain_bearer(host: str, repository: str, creds: Optional[dict], *,
                  request: Callable, api_base: str = "", scope: Optional[str] = None,
                  realm_hosts: Optional[Iterable[str]] = None) -> Optional[str]:
    """Resolve a Bearer token: probe ``<api_base>/v2/``; on ``401`` exchange the operator's Basic
    credential (or anonymously) at the challenge realm (:func:`exchange_challenge`). The scope
    defaults to ``repository:<repository>:pull``; pass ``scope`` for another resource
    (``registry:catalog:*``, or ``""`` for none). Returns None when the registry needs no auth.
    Raises RegistryAuthError."""
    creds = creds or {}
    if creds.get("bearer"):                            # operator-supplied token (e.g. short-lived)
        return str(creds["bearer"])
    base = _base(api_base)
    status, headers, _ = request(f"https://{host}{base}/v2/", allowed_hosts={host})
    if status == 200:
        return None
    if status != 401:
        raise RegistryAuthError(f"unexpected /v2/ status {status}")
    return exchange_challenge(
        host, headers.get("www-authenticate", ""), creds, request=request,
        default_scope=(f"repository:{repository}:pull" if scope is None else scope),
        realm_hosts=realm_hosts)


def exchange_challenge(host: str, challenge: str, creds: Optional[dict], *, request: Callable,
                       default_scope: str, realm_hosts: Optional[Iterable[str]] = None) -> str:
    """Trade a ``401``'s ``WWW-Authenticate: Bearer`` challenge for a token at its realm.

    ``realm_hosts`` (hostnames) PINS where the realm may be: a realm on any other host is refused
    BEFORE the Basic credential is built, so neither the registry nor anything able to rewrite its
    challenge can send the operator's key to a host of its choosing. ``None`` keeps the
    learned-at-runtime realm the original kinds rely on. The challenge's own ``scope`` wins over
    ``default_scope``; an empty scope is not sent."""
    creds = creds or {}
    ch = _parse_challenge(challenge)
    realm = (ch or {}).get("realm")
    if not realm or urlparse(realm).scheme != "https":
        raise RegistryAuthError("no https Bearer realm in the auth challenge")
    realm_host = (urlparse(realm).hostname or "").lower()
    if realm_hosts is not None:
        trusted = sorted({h.lower() for h in realm_hosts})
        if realm_host not in trusted:
            raise RegistryAuthError(
                f"auth realm host {realm_host!r} is not one this connector trusts "
                f"({', '.join(trusted)}) — the credential was not sent")
    scope = ch.get("scope") or default_scope
    q = urlencode([(k, v) for k, v in (("service", ch.get("service", "")), ("scope", scope)) if v])
    token_url = realm + (("&" if "?" in realm else "?") + q if q else "")
    req_headers: Dict[str, str] = {}
    if creds.get("username") is not None:
        basic = base64.b64encode(f"{creds['username']}:{creds.get('password', '')}".encode()).decode()
        req_headers["Authorization"] = "Basic " + basic
    status2, _, body = request(token_url, allowed_hosts={host, realm_host}, headers=req_headers)
    if status2 != 200:
        raise RegistryAuthError(f"token exchange failed ({status2}) at the auth realm")
    try:
        tok = json.loads(body or b"{}")
    except Exception:
        raise RegistryAuthError("auth response was not JSON")
    bearer = (tok.get("token") or tok.get("access_token")) if isinstance(tok, dict) else None
    if not bearer:
        raise RegistryAuthError("no token in the auth response")
    return str(bearer)


# ── manifest + layer pull ──────────────────────────────────────────────────────
def fetch_manifest(host: str, repository: str, reference: str, bearer: Optional[str], *,
                   request: Callable, api_base: str = "") -> Tuple[dict, str]:
    """GET ``<api_base>/v2/<repo>/manifests/<ref>`` → ``(manifest, content_digest)`` (the digest
    from the ``Docker-Content-Digest`` header, for a stable node/SBOM identity)."""
    headers = {"Accept": ", ".join(list(_MANIFEST_LIST_TYPES) + _MANIFEST_TYPES)}
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    status, resp_headers, body = request(
        f"https://{host}{_base(api_base)}/v2/{repository}/manifests/{reference}",
        allowed_hosts={host}, headers=headers)
    if status != 200:
        raise ImageFetchUnavailable(f"manifest {reference} status {status}")
    try:
        man = json.loads(body or b"{}")
    except Exception:
        raise ImageFetchUnavailable("manifest was not JSON")
    return man, (resp_headers.get("docker-content-digest") or "")


_MOVING_TAGS = ("latest", "stable", "release", "current", "edge", "main")


def _tag_recency_key(tag: str):
    """A best-effort 'newest-first' sort key (higher = newer). The Registry v2 ``/tags/list`` gives
    NO push timestamp, so we approximate: moving tags (``latest``/``stable``/…) rank highest, then
    version-ish tags by their numeric components DESCENDING (so ``1.10`` > ``1.9`` > ``1.2``), then
    everything else. Used with ``reverse=True``. This is a heuristic, not a true chronological order
    — but it matches operator intent for the common semver/moving-tag repo far better than the
    alphabetical order the raw list arrives in (where ``latest`` and high versions sort LAST)."""
    t = tag.lower()
    if t in _MOVING_TAGS:
        return (3, ())
    nums = tuple(int(x) for x in re.findall(r"\d+", tag)[:8])
    if nums:
        return (2, nums)
    return (1, ())


# ── listings: catalog + tags, paged, validated, and honest about what they missed ──
@dataclass
class Listing:
    """What a catalog or tag listing returned. ``gap`` is None only when the listing is complete
    for the credential used; otherwise it says why it is not (refused, not served, truncated,
    anonymous, empty) — a caller must never read ``items == []`` with a gap as "nothing there"."""
    items: List[str] = field(default_factory=list)
    gap: Optional[str] = None
    status: Optional[int] = None       # the HTTP status that stopped the listing, if one did
    seen: int = 0                      # names the registry returned
    invalid: int = 0                   # ... that were not valid names (dropped, never put in a URL)
    filtered: int = 0                  # ... that the caller's ``keep`` rejected


_LINK_NEXT = re.compile(r'<([^<>]*)>\s*;\s*rel="?next"?', re.IGNORECASE)


def _next_page(headers: Dict[str, str], host: str,
               listing_path: str) -> Tuple[Optional[str], Optional[str]]:
    """The ``Link: <…>; rel="next"`` continuation of a paged listing → ``(url, None)``, ``(None,
    None)`` at the last page, or ``(None, reason)`` when the link may not be followed: it is
    followed only on the registry's own host and only to the same listing endpoint."""
    m = _LINK_NEXT.search((headers or {}).get("link", "") or "")
    if not m:
        return None, None
    p = urlparse(m.group(1).strip())
    if p.scheme or p.netloc:
        if p.scheme != "https" or p.netloc.lower() != host.lower():
            return None, "the next-page link leaves the registry host, so it was not followed"
    path = p.path or ""
    if (not path.startswith("/") or not path.endswith(listing_path) or "//" in path
            or "/./" in path or "/../" in path):
        return None, "the next-page link points outside the listing, so it was not followed"
    return f"https://{host}{path}" + (f"?{p.query}" if p.query else ""), None


def _json_list(body: bytes, key: str) -> Optional[list]:
    try:
        data = json.loads(body or b"{}")
    except Exception:
        return None
    got = data.get(key) if isinstance(data, dict) else None
    if got is None and isinstance(data, dict):
        return []                                      # a registry may send {"tags": null}
    return got if isinstance(got, list) else None


def list_tags_checked(host: str, repository: str, bearer: Optional[str], *, request: Callable,
                      api_base: str = "", keep: Optional[Callable[[str], bool]] = None,
                      max_pages: int = 50, max_seen: int = 10000) -> Listing:
    """Enumerate a repo's tags via ``GET <api_base>/v2/<repo>/tags/list``, following ``Link``
    pages on the same host. Invalid tag names are dropped (counted); ``keep`` filters BEFORE the
    newest-first ordering, so a caller's ``[:newest_n]`` cut picks the newest tags the filter
    kept. Never raises: a failure, a refusal or a truncation is the Listing's ``gap``."""
    out = Listing()
    try:
        base = _base(api_base)
    except RegistryAuthError as e:
        out.gap = str(e)
        return out
    if not valid_repository(repository):
        out.gap = "the repository name is not valid, so its tags were not listed"
        return out
    listing_path = f"/v2/{repository}/tags/list"
    url = f"https://{host}{base}{listing_path}"
    headers = {"Authorization": "Bearer " + bearer} if bearer else {}
    kept: List[str] = []
    for _ in range(max(1, max_pages)):
        try:
            status, hdrs, body = request(url, allowed_hosts={host}, headers=headers)
        except Exception as e:
            out.gap = f"tag listing failed: {e}"
            break
        if status != 200:
            out.status = status
            out.gap = (f"tag listing {'refused' if status in (401, 403) else 'failed'} "
                       f"(HTTP {status})")
            break
        tags = _json_list(body, "tags")
        if tags is None:
            out.gap = "tag listing was not the expected JSON"
            break
        for t in tags:
            out.seen += 1
            if not valid_tag(t):
                out.invalid += 1
            elif keep is not None and not keep(t):
                out.filtered += 1
            else:
                kept.append(t)
        nxt, why = _next_page(hdrs, host, listing_path)
        if why:
            out.gap = why
            break
        if not nxt:
            break
        if out.seen >= max_seen:
            out.gap = f"tag listing truncated at {out.seen} tags"
            break
        url = nxt
    else:
        out.gap = f"tag listing truncated after {max_pages} pages"
    out.items = sorted(set(kept), key=lambda t: (_tag_recency_key(t), t), reverse=True)
    return out


def list_tags(host: str, repository: str, bearer: Optional[str], *, request: Callable,
              max_tags: int = 500, api_base: str = "") -> List[str]:
    """Enumerate a repo's tags, ordered BEST-EFFORT newest-first (see ``_tag_recency_key``) and
    bounded to ``max_tags`` — so a downstream ``[:newest_n]`` slice picks the newest N, not the
    alphabetically-first N. FAIL-OPEN — an error / non-200 returns ``[]`` rather than raising.
    Callers that must tell "no tags" from "could not list" use :func:`list_tags_checked`."""
    got = list_tags_checked(host, repository, bearer, request=request, api_base=api_base)
    return got.items[:max(1, max_tags)]


#: Why an empty catalog is a gap and not a clean registry: registries filter the catalog by what
#: the credential may read (Quay answers an anonymous caller 200 with an empty list).
EMPTY_CATALOG = ("the catalog returned no repositories for this credential — a registry that "
                 "filters its catalog by permission returns an empty list to a credential that "
                 "cannot read, so this is not evidence the registry is empty")


def enumerate_catalog(host: str, creds: Optional[dict], *, request: Callable, api_base: str = "",
                      scope: str = "registry:catalog:*",
                      realm_hosts: Optional[Iterable[str]] = None, max_repositories: int = 100,
                      max_pages: int = 50, page_size: int = 100) -> Listing:
    """Discover repositories through ``GET <api_base>/v2/_catalog`` (paged by ``Link``, bounded by
    ``max_repositories``). The token is asked for with ``scope`` (``registry:catalog:*`` per the
    distribution token spec; ``""`` asks for none). A registry that answers ``/v2/`` anonymously
    but challenges the catalog itself is answered once from that challenge.

    Never raises, and never reports an incomplete catalog as complete: a refusal, a missing
    endpoint, a truncation, invalid names, an empty list, or a catalog listed without the
    configured credential each set ``gap``."""
    out = Listing()
    creds = creds or {}
    reasons: List[str] = []
    names: List[str] = []
    try:
        base = _base(api_base)
        bearer = obtain_bearer(host, "", creds, request=request, api_base=base, scope=scope,
                               realm_hosts=realm_hosts)
    except Exception as e:
        out.gap = f"catalog not enumerated: the credential exchange failed ({e})"
        return out
    listing_path = "/v2/_catalog"
    url = f"https://{host}{base}{listing_path}?n={max(1, page_size)}"
    retried = False
    pages = 0
    while True:
        if pages >= max(1, max_pages):
            reasons.append(f"catalog truncated after {max_pages} pages")
            break
        pages += 1
        headers = {"Authorization": "Bearer " + bearer} if bearer else {}
        try:
            status, hdrs, body = request(url, allowed_hosts={host}, headers=headers)
        except Exception as e:
            reasons.append(f"catalog request failed ({e})")
            break
        challenge = (hdrs or {}).get("www-authenticate", "")
        if status == 401 and not retried and _parse_challenge(challenge):
            retried = True                             # the catalog's own challenge, answered once
            pages -= 1
            try:
                bearer = exchange_challenge(host, challenge, creds, request=request,
                                            default_scope=scope, realm_hosts=realm_hosts)
            except Exception as e:
                reasons.append(f"catalog not enumerated: the credential exchange failed ({e})")
                break
            continue
        if status != 200:
            out.status = status
            verb = "refused" if status in (401, 403) else "not served"
            reasons.append(f"catalog {verb} (HTTP {status})")
            break
        repos = _json_list(body, "repositories")
        if repos is None:
            reasons.append("the catalog was not the expected JSON")
            break
        full = False
        for r in repos:
            out.seen += 1
            if not valid_repository(r):
                out.invalid += 1
            elif len(names) >= max(1, max_repositories):
                full = True
            else:
                names.append(r)
        nxt, why = _next_page(hdrs, host, listing_path)
        if full or (nxt and len(names) >= max(1, max_repositories)):
            reasons.append(f"catalog truncated at {len(names)} repositories (max_repositories)")
            break
        if why:
            reasons.append(why)
            break
        if not nxt:
            # A registry that honours ?n= but signals more pages some other way would stop here
            # after exactly one full page; say so rather than call that page the whole catalog.
            if len(repos) == max(1, page_size):
                reasons.append(f"the catalog returned a full page of {len(repos)} with no "
                               f"next-page link, so it may be truncated")
            break
        url = nxt
    if out.invalid:
        reasons.append(f"{out.invalid} catalog entries had invalid repository names and were "
                       f"skipped")
    if bearer is None and creds.get("username") is not None:
        reasons.append("the catalog was listed anonymously: the registry never asked for the "
                       "configured credential, so it shows only what anonymous may see")
    if not reasons and out.seen == 0:
        reasons.append(EMPTY_CATALOG)
    out.items = list(dict.fromkeys(names))
    out.gap = "; ".join(reasons) or None
    return out


def pull_layers(ref: str, creds: Optional[dict], *, request: Callable, blob_get: Callable,
                max_layers: int = 200, max_image_bytes: Optional[int] = None,
                notes: Optional[List[str]] = None, api_base: str = "",
                realm_hosts: Optional[Iterable[str]] = None,
                index_out: Optional[List[str]] = None) -> Tuple[List[bytes], str]:
    """Return ``(ordered rootfs layer bytes, resolved image digest)`` for the OCI image ``ref``.
    Resolves a manifest list to its linux/amd64 child; ``index_out`` (when given) receives
    the list's own digest, which is what a running container's ``imageID`` usually names. Config + foreign/non-distributable layers are
    legitimately NOT part of a linux rootfs and are skipped.

    FAIL-CLOSED on anything that would leave a PARTIAL rootfs scanned as clean — because the manifest
    is served by an UNTRUSTED registry (unlike ECR's first-party manifest). A zstd layer we cannot
    decompress (tarfile has no zstd codec, and the air-gap wheelhouse ships none), a rootfs layer
    entry with no digest, a manifest declaring MORE than ``max_layers`` layers, or a failed blob all
    raise ImageFetchUnavailable rather than silently dropping bytes (which merge_layers could not see
    → an empty package DB would read as a false-clean). A running ``max_image_bytes`` budget caps
    peak memory so a hostile registry cannot make us buffer an unbounded image before the size gate."""
    host, repository, reference = parse_ref(ref)
    base = _base(api_base)
    bearer = obtain_bearer(host, repository, creds, request=request, api_base=base,
                           realm_hosts=realm_hosts)
    man, digest = fetch_manifest(host, repository, reference, bearer, request=request, api_base=base)
    if man.get("mediaType") in _MANIFEST_LIST_TYPES or "manifests" in man:
        if index_out is not None and digest:
            index_out.append(digest)
        child = _select_child_digest(man)
        if not child:
            if notes is not None:
                notes.append("no linux/amd64 child manifest")
            return [], (digest or reference)
        man, child_digest = fetch_manifest(host, repository, child, bearer, request=request,
                                           api_base=base)
        digest = child_digest or child
    resolved = digest or (reference if reference.startswith("sha256:") else "")
    raw = man.get("layers", []) or []
    if len(raw) > max_layers:                          # truncating would silently drop a rootfs layer
        raise ImageFetchUnavailable(
            f"manifest declares {len(raw)} layers (> max_layers={max_layers}) — refusing a truncated rootfs")
    layers: List[bytes] = []
    budget = max_image_bytes
    hdrs = {"Authorization": "Bearer " + bearer} if bearer else {}
    for layer in raw:
        lmt = layer.get("mediaType", "")
        if lmt in _CONFIG_TYPES or lmt in _SKIP_LAYER_TYPES:
            continue                                   # config / foreign — not a linux rootfs layer
        if lmt.endswith("+zstd"):                      # cannot decompress → would be a partial rootfs
            raise ImageFetchUnavailable(
                f"zstd layer cannot be decompressed (partial rootfs): {layer.get('digest')}")
        ld = layer.get("digest")
        if not ld:                                     # a rootfs layer with no digest → malformed manifest
            raise ImageFetchUnavailable("rootfs layer entry has no digest — refusing a partial rootfs")
        try:
            url = f"https://{host}{base}/v2/{repository}/blobs/{ld}"
            b = (blob_get(url, headers=hdrs, allowed_hosts={host}) if budget is None
                 else blob_get(url, headers=hdrs, allowed_hosts={host}, max_bytes=max(1, budget + 1)))
        except ImageFetchUnavailable:
            raise
        except Exception as e:
            raise ImageFetchUnavailable(f"layer blob fetch failed ({ld}): {e}")
        layers.append(b)
        if budget is not None:
            budget -= len(b)
            if budget < 0:                             # bounds PEAK memory, not just the post-fetch total
                raise ImageFetchUnavailable("image exceeds max_image_bytes — refusing (fail-closed)")
    return layers, resolved


def scan_oci_image(ref: str, creds: Optional[dict], *, request: Callable, blob_get: Callable,
                   feed, epss, kev, exploits=frozenset(), max_layers: int = 200,
                   max_image_bytes: Optional[int] = None, do_secrets: bool = True,
                   notes: Optional[List[str]] = None, api_base: str = "",
                   realm_hosts: Optional[Iterable[str]] = None,
                   index_digests: Optional[Dict[str, str]] = None):
    """Pull an OCI image from a non-AWS registry and run the SHARED rootfs+OSV scan.
    ``index_digests`` (when given) maps the result's node id to the digest of the manifest
    list the image was resolved from, so a running container can be matched to it. Never raises:
    a pull/auth failure returns an ``ok=False`` RegistryImageResult with a note (the caller keeps
    any native findings), exactly like the ECR ``scan_registry_image`` contract. The node identity
    is where the image was pulled from — ``host[api_base]/repository`` — so two Artifactory
    repositories served under different API paths never share an identity."""
    host, repository, reference = parse_ref(ref)
    n = notes if notes is not None else []
    base = api_base if valid_api_base(api_base or "") else ""
    repo_uri = f"{host}{base}/{repository}"

    def _fail(node_id, note):
        return aws_registry_sbom.RegistryImageResult(reference, [reference], node_id, False, None, [], None, note)

    index: List[str] = []
    try:
        layers, digest = pull_layers(ref, creds, request=request, blob_get=blob_get,
                                     max_layers=max_layers, max_image_bytes=max_image_bytes, notes=n,
                                     api_base=api_base, realm_hosts=realm_hosts, index_out=index)
    except (ImageFetchUnavailable, RegistryAuthError) as e:
        n.append(f"{repo_uri}:{reference} pull incomplete (fail-closed): {e}")
        return _fail(f"{repo_uri}:{reference}", f"pull-failed: {e}")
    except Exception as e:                              # denial / unexpected — never a partial scan
        n.append(f"{repo_uri}:{reference} denied/unavailable: {e}")
        return _fail(f"{repo_uri}:{reference}", f"denied: {e}")
    id_digest = digest or reference
    node_id = f"{repo_uri}@{digest}" if digest else f"{repo_uri}:{reference}"
    if index and index_digests is not None:
        index_digests[node_id] = index[0]
    return aws_registry_sbom.scan_pulled_layers(
        layers, repo=repository, repo_uri=repo_uri, digest=id_digest, tags=[reference],
        node_id=node_id, feed=feed, epss=epss, kev=kev, exploits=exploits,
        max_image_bytes=max_image_bytes, do_secrets=do_secrets, notes=n)
