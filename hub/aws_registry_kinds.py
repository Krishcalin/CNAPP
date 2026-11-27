#!/usr/bin/env python3
"""aws_registry_kinds.py — what each named registry kind needs beyond the one Registry v2 Bearer
dance, and the include/exclude patterns a connector filters its enumeration with (P0.7).

PURE: data and validation, no network primitive (all registry egress stays in
``aws_layer_fetch``). Its caller is ``aws_registry_connectors``: at the config boundary
(``parse_connector``) and in the scan orchestrator (``scan_connector``).

Vendor behaviour this module relies on, and where it comes from:

``gar``          Google Artifact Registry, ``LOCATION-docker.pkg.dev``. ``docker login`` takes
                 the username ``_json_key`` (the key file as password), ``_json_key_base64`` (the
                 base64-encoded key) or ``oauth2accesstoken`` (an access token, valid 60
                 minutes); Google's Docker API reference also sends an access token directly as
                 a Bearer. Images are ``PROJECT/REPOSITORY/IMAGE``. Google documents no
                 ``/v2/_catalog``: listing images needs the Artifact Registry API
                 (``artifactregistry.dockerimages.list``), which this connector does not call, so
                 discovery is refused and repositories are listed explicitly.
``quay``         quay.io or Red Hat Quay. A robot account logs in as ``<namespace>+<robot>`` with
                 its token as the password, against the registry's own ``/v2/auth`` realm.
                 ``/v2/_catalog`` lists what the credential can see; an anonymous caller gets the
                 public repositories at most, and possibly an empty list.
``artifactory``  JFrog. Three Docker access methods: the repository path
                 (``<host>/<repo-key>/<image>``, the default), a subdomain or port per repository
                 (the key is in the host), or the REST path
                 ``/artifactory/api/docker/<repo-key>/v2/`` that a reverse proxy rewrites to. The
                 catalog is the REST API's List Docker Repositories
                 (``/api/docker/<repo-key>/v2/_catalog``, read permission). The token realm is
                 Artifactory's own ``…/v2/token``, written with its configured base URL; behind a
                 proxy that can be another hostname, which ``config.realm_hosts`` must name.
``nexus``        Sonatype Nexus Repository. A Docker repository is reached through a connector
                 port (``<host>:<port>/<image>``), path-based routing (3.83+,
                 ``<host>/<repo-name>/<image>``) or the repository path
                 ``/repository/<repo-name>/v2/``. Docker clients need its Docker Bearer Token
                 Realm, so the Bearer dance applies.
``dtr``          Mirantis Secure Registry, formerly Docker Trusted Registry (``msr`` is an
                 alias). Token authentication; the catalog is served to an administrator.

The original kinds (``ghcr``, ``dockerhub``, ``harbor``, ``acr``, ``generic``) keep the realm they
learn at runtime; every named kind PINS the realm to the registry's own hostname (plus any
``config.realm_hosts``), so a credential is never sent to a realm the configuration did not name.

PATTERNS. ``include`` / ``exclude`` are objects ``{"repositories": [...], "tags": [...]}`` of
Python regular expressions, compiled when the connector is parsed. Each pattern must match the
WHOLE name (``re.fullmatch``): a repository pattern sees the repository path as the connector
addresses it (``team/app``), a tag pattern sees ``repository:tag`` (``team/app:v1.2``). Write
``.*`` where a substring is meant. A name is kept when no include pattern exists or one matches,
and no exclude pattern matches (exclude wins). Repository patterns filter DISCOVERED repositories;
tag patterns filter enumerated tags BEFORE the ``newest_n`` cut; explicit ``images`` are never
filtered. Because Python's ``re`` backtracks and tag names are written by whoever can push, a
pattern is refused when it can backtrack catastrophically: a variable-length repetition inside a
repeated group (``(a+)+``, ``(a?){30}``), alternation inside a repetition, a backreference, more
than ``MAX_UNBOUNDED`` wide repetitions or more than ``MAX_CHOICES`` optional parts and
alternations. Names are bounded too (a repository is at most 255 characters, a tag 128).

WILDCARDS. A pattern may also be ``{"wildcard": "*:latest"}`` (a plain string, or
``{"regex": ...}``, is a regular expression). In a wildcard ``*`` is any run of characters
except ``:`` and ``?`` is one such character; everything else is literal. A repository path
holds no ``:`` and a tag holds no ``:`` or ``/``, so ``*:latest`` is "any repository, tag
latest" and ``team/*`` is every repository under ``team/``. A wildcard is turned into a regular
expression and passes the same backtracking checks, so it may hold at most ``MAX_UNBOUNDED``
runs of ``*``. ``explain`` says, for one ``repository[:tag]``, which patterns matched at each
level and whether the name is kept, without reading anything.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Pattern, Tuple
from urllib.parse import urlparse

from engine import aws_registry_oci as OCI

try:                                                   # Python 3.11+
    from re import _constants as _sre_c
    from re import _parser as _sre_parse
except ImportError:                                    # pragma: no cover - Python 3.10
    import sre_constants as _sre_c                     # type: ignore[no-redef]
    import sre_parse as _sre_parse                     # type: ignore[no-redef]


class KindConfigError(ValueError):
    """A connector setting its kind cannot accept. Raised at the config boundary, never mid-scan."""


_AUTH_ALL = ("anonymous", "basic", "token")
_AUTH_NO_TOKEN = ("anonymous", "basic")


@dataclass(frozen=True)
class KindProfile:
    kind: str
    label: str
    default_host: str = ""
    host_re: Optional[Pattern] = None          # fullmatch on the configured host, when set
    host_rule: str = ""                        # what host_re requires, for the error message
    auth_modes: Tuple[str, ...] = _AUTH_ALL
    usernames: Tuple[str, ...] = ()            # the basic-auth usernames the vendor accepts
    pin_realm: bool = False                    # the token realm must be on the registry's host
    min_segments: int = 1                      # repository path segments
    segments_rule: str = ""
    catalog_refusal: str = ""                  # non-empty: discovery is refused, and why
    catalog_scope: str = "registry:catalog:*"  # the token scope a catalog read asks for
    catalog_denied_hint: str = ""              # added to a 401/403 catalog gap
    layouts: Tuple[str, ...] = ()              # config.layout values; the first is the default


_GAR_HOST = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*-docker\.pkg\.dev")

PROFILES: Dict[str, KindProfile] = {p.kind: p for p in (
    KindProfile("ghcr", "GitHub GHCR", default_host="ghcr.io",
                catalog_refusal="GitHub does not document /v2/_catalog for GHCR; "
                                "list repositories explicitly"),
    KindProfile("dockerhub", "Docker Hub", default_host="registry-1.docker.io",
                catalog_refusal="Docker Hub does not implement /v2/_catalog; "
                                "list repositories explicitly"),
    KindProfile("harbor", "Harbor",
                catalog_denied_hint="Harbor may serve /v2/_catalog only to a system administrator"),
    KindProfile("acr", "Azure ACR"),
    KindProfile("generic", "OCI registry"),
    KindProfile("gar", "Google Artifact Registry", host_re=_GAR_HOST,
                host_rule="an Artifact Registry Docker host (LOCATION-docker.pkg.dev)",
                usernames=("_json_key", "_json_key_base64", "oauth2accesstoken"),
                pin_realm=True, min_segments=3, segments_rule="PROJECT/REPOSITORY/IMAGE",
                catalog_refusal="Google documents no /v2/_catalog for Artifact Registry; "
                                "enumerating images needs the Artifact Registry API "
                                "(artifactregistry.dockerimages.list), which this connector does "
                                "not call — list PROJECT/REPOSITORY/IMAGE paths in repositories"),
    KindProfile("quay", "Quay", default_host="quay.io", auth_modes=_AUTH_NO_TOKEN,
                pin_realm=True, catalog_scope="",
                catalog_denied_hint="Quay lists only the repositories this credential can read"),
    KindProfile("artifactory", "JFrog Artifactory", auth_modes=_AUTH_NO_TOKEN, pin_realm=True,
                layouts=("repository_path", "api", "host"),
                catalog_denied_hint="Artifactory's catalog needs read permission on the "
                                    "repository"),
    KindProfile("nexus", "Sonatype Nexus", auth_modes=_AUTH_NO_TOKEN, pin_realm=True,
                layouts=("port", "repository", "path"),
                catalog_denied_hint="Nexus needs the Docker Bearer Token Realm and read "
                                    "permission on the repository"),
    KindProfile("dtr", "Mirantis MSR / DTR", auth_modes=_AUTH_NO_TOKEN, pin_realm=True,
                catalog_denied_hint="MSR/DTR serves /v2/_catalog to an administrator "
                                    "credential only"),
)}
KINDS: Tuple[str, ...] = tuple(PROFILES)
ALIASES = {"msr": "dtr", "jfrog": "artifactory"}


def canonical(kind) -> str:
    k = str(kind or "generic").strip().lower()
    return ALIASES.get(k, k)


def profile(kind) -> KindProfile:
    """The profile of ``kind`` (an alias resolves); an unknown kind gets the generic profile —
    which pins nothing and permits nothing extra, so it never widens what a connector may do."""
    return PROFILES.get(canonical(kind), PROFILES["generic"])


def check_host(prof: KindProfile, host: str) -> None:
    if prof.host_re is not None and not prof.host_re.fullmatch(host):
        raise KindConfigError(f"host {host!r} is not {prof.host_rule}")


def check_auth(prof: KindProfile, auth: str, username) -> None:
    if auth not in prof.auth_modes:
        raise KindConfigError(f"auth {auth!r} is not supported for {prof.label} "
                              f"(one of {', '.join(prof.auth_modes)})")
    if auth != "basic":
        return
    if prof.usernames and username not in prof.usernames:
        raise KindConfigError(f"{prof.label} basic auth takes the username "
                              f"{' / '.join(prof.usernames)}")
    if prof.kind == "quay" and "+" in str(username):
        parts = str(username).split("+")
        if len(parts) != 2 or not all(p.strip() for p in parts):
            raise KindConfigError("a Quay robot account is <namespace>+<robot>")


def check_secret(prof: KindProfile, username, secret: str) -> None:
    """Refuse a GAR key that is not a service-account key BEFORE it is sent anywhere — so a wrong
    secret (the base64 form under ``_json_key``, a token under a key name) is a clear local error,
    not an opaque 401. The message never quotes the secret."""
    if prof.kind != "gar" or username not in ("_json_key", "_json_key_base64"):
        return
    raw = secret
    if username == "_json_key_base64":
        try:
            raw = base64.b64decode("".join(str(secret).split()), validate=True).decode("utf-8")
        except Exception:
            raise KindConfigError("the _json_key_base64 secret is not base64 — store the "
                                  "base64-encoded key file, or use _json_key for the raw JSON") from None
    try:
        key = json.loads(raw)
    except Exception:
        raise KindConfigError(f"the {username} secret is not a JSON service-account key") from None
    if not isinstance(key, dict) or not key.get("client_email") or not key.get("private_key"):
        raise KindConfigError(f"the {username} secret is not a service-account key "
                              f"(it needs client_email and private_key)")


# ── layouts: where /v2/ lives, and where the catalog does ─────────────────────
@dataclass(frozen=True)
class Layout:
    name: str = ""
    api_base: str = ""            # path before /v2/ for tags, manifests and blobs
    catalog_base: str = ""        # path before /v2/_catalog
    repo_prefix: str = ""         # configured repositories carry it; catalog names receive it
    catalog_refusal: str = ""


_KEY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def _key(config: dict, name: str, what: str) -> str:
    v = config.get(name)
    if not isinstance(v, str) or not v.strip():
        raise KindConfigError(f"config.{name} is required for this layout ({what})")
    v = v.strip()
    if not _KEY_RE.fullmatch(v):
        raise KindConfigError(f"config.{name} must be {what}: letters, digits, '.', '_' or '-', "
                              f"starting with a letter or digit, at most 64 characters")
    return v


def resolve_layout(prof: KindProfile, config: dict) -> Layout:
    if not prof.layouts:
        if config.get("layout") not in (None, ""):
            raise KindConfigError(f"layout is not a setting of {prof.label}")
        return Layout()
    name = str(config.get("layout") or prof.layouts[0]).strip().lower()
    if name not in prof.layouts:
        raise KindConfigError(f"unknown layout {name!r} for {prof.label} "
                              f"(one of {', '.join(prof.layouts)})")
    if prof.kind == "artifactory":
        if name == "host":                                 # subdomain or port method
            return Layout(name)
        key = _key(config, "repo_key", "an Artifactory Docker repository key")
        rest = f"/artifactory/api/docker/{key}"
        if name == "api":
            return Layout(name, rest, rest)
        return Layout(name, "", rest, key + "/")           # repository path: pulls at the root
    if name == "port":                                     # nexus connector port
        return Layout(name)
    key = _key(config, "repo_name", "a Nexus Docker repository name")
    if name == "repository":
        return Layout(name, f"/repository/{key}", f"/repository/{key}")
    return Layout(name, "", "", key + "/", catalog_refusal=(
        "Nexus path-based routing has no documented /v2/_catalog location; list repositories "
        "explicitly, or use the repository layout"))


def discovery_refusal(prof: KindProfile, layout: Layout) -> str:
    return prof.catalog_refusal or layout.catalog_refusal


_HOSTNAME_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")


def realm_hosts_for(prof: KindProfile, host: str, config: dict) -> Optional[Tuple[str, ...]]:
    """The hostnames a token realm may be on, or None (learned at runtime: the original kinds).
    A named kind pins it to the registry's own hostname; ``config.realm_hosts`` adds names (and,
    on an original kind, turns the pin on)."""
    extra = config.get("realm_hosts")
    if extra is None and not prof.pin_realm:
        return None
    names = set()
    if extra is not None:
        if not isinstance(extra, list) or not extra:
            raise KindConfigError("config.realm_hosts must be a non-empty list of bare hostnames")
        for h in extra:
            if not isinstance(h, str) or not _HOSTNAME_RE.fullmatch(h.strip().lower()):
                raise KindConfigError("config.realm_hosts entries must be bare hostnames "
                                      "(no scheme, port or path)")
            names.add(h.strip().lower())
    names.add((urlparse("https://" + host).hostname or host).lower())
    return tuple(sorted(names))


def check_repository(prof: KindProfile, layout: Layout, repo: str, where: str) -> None:
    if not OCI.valid_repository(repo):
        raise KindConfigError(f"{where} {repo!r} is not a valid repository path")
    if layout.repo_prefix and not repo.startswith(layout.repo_prefix):
        raise KindConfigError(f"{where} {repo!r} must start with {layout.repo_prefix!r} under the "
                              f"{layout.name} layout (the path you would docker pull)")
    if len(repo.split("/")) < prof.min_segments:
        raise KindConfigError(f"{where} {repo!r} must be {prof.segments_rule} for {prof.label}")


# ── include / exclude patterns ────────────────────────────────────────────────
MAX_PATTERN_LEN = 256
MAX_PATTERNS = 32
MAX_UNBOUNDED = 3
MAX_CHOICES = 6
MAX_SUBJECT_LEN = 512          # a repository (<=255) plus ':' plus a tag (<=128) fits with room
_LEVELS = ("repositories", "tags")
_REPEATS = tuple(getattr(_sre_c, n) for n in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT")
                 if hasattr(_sre_c, n))
_BACKREFS = tuple(getattr(_sre_c, n) for n in ("GROUPREF", "GROUPREF_EXISTS") if hasattr(_sre_c, n))
_ATOMIC = getattr(_sre_c, "ATOMIC_GROUP", None)

_Rule = Tuple[str, Pattern]


def _shape(items, where: str, inside: bool, tally: List[int]) -> None:
    """Walk a parsed pattern and refuse what backtracks catastrophically. ``inside``: we are within
    a repetition that can match more than once. ``tally`` counts [wide repetitions (``*``, ``+``,
    ``{m,n}`` with n-m >= 2), choice points (``?``-like repetitions and alternations)].

    The three shapes refused outright are the exponential ones: a VARIABLE-length repetition
    inside a repetition (``(a+)+``, and ``(a?){30}`` — an optional in a counted group is just as
    ambiguous), an alternation inside a repetition (``(a|ab)*``), and a backreference. The budgets
    bound the polynomial rest: k wide repetitions cost up to n^k on a name that does not match,
    and k choice points up to 2^k."""
    for op, av in items:
        if op in _REPEATS:
            lo, hi, sub = av
            if inside and lo != hi:
                raise KindConfigError(
                    f"{where} has nested repetition (a variable-length repeat inside a repeated "
                    f"group), which can backtrack exponentially — use a character class such as "
                    f"[0-9.]+ instead")
            if hi - lo >= 2:
                tally[0] += 1
            elif hi - lo == 1:
                tally[1] += 1
            _shape(sub, where, inside or hi >= 2, tally)
        elif op == _sre_c.BRANCH:
            if inside:
                raise KindConfigError(
                    f"{where} has alternation inside a repetition, which can backtrack "
                    f"exponentially — repeat a character class, or list the alternatives as "
                    f"separate patterns")
            tally[1] += 1
            for branch in av[1]:
                _shape(branch, where, inside, tally)
        elif op == _sre_c.SUBPATTERN:
            _shape(av[-1], where, inside, tally)
        elif op in (_sre_c.ASSERT, _sre_c.ASSERT_NOT):
            _shape(av[1], where, inside, tally)
        elif op in _BACKREFS:
            raise KindConfigError(f"{where} uses a backreference, which can backtrack "
                                  f"exponentially")
        elif _ATOMIC is not None and op == _ATOMIC:
            _shape(av, where, inside, tally)


def wildcard_regex(w: str) -> str:
    """The regular expression a wildcard stands for: ``*`` is ``[^:]*`` (a run of ``*`` is
    one), ``?`` is ``[^:]``, anything else is literal."""
    out, star = [], False
    for ch in w:
        if ch == "*":
            if not star:
                out.append("[^:]*")
            star = True
            continue
        star = False
        out.append("[^:]" if ch == "?" else re.escape(ch))
    return "".join(out)


def _wildcard_stars(w: str) -> int:
    return len([run for run in re.split(r"[^*]+", w) if run])


def show_rule(src) -> str:
    """A pattern as the operator wrote it, for a message: ``'*:latest' (wildcard)``."""
    if isinstance(src, dict):
        return f"{src.get('wildcard')!r} (wildcard)"
    return repr(src)


def rule_view(src) -> dict:
    """A pattern as the console shows it: ``{"kind": "wildcard"|"regex", "pattern"}``."""
    if isinstance(src, dict):
        return {"kind": "wildcard", "pattern": src.get("wildcard")}
    return {"kind": "regex", "pattern": src}


def compile_pattern(p, where: str) -> _Rule:
    """A plain string or ``{"regex": ...}`` is a regular expression; ``{"wildcard": ...}`` is
    a wildcard. Every form ends as a regular expression that passed the same checks."""
    if isinstance(p, dict):
        keys = set(p)
        if keys == {"regex"}:
            p = p["regex"]
        elif keys == {"wildcard"}:
            w = p["wildcard"]
            if not isinstance(w, str) or not w:
                raise KindConfigError(f"{where}.wildcard must be a non-empty string")
            if len(w) > MAX_PATTERN_LEN:
                raise KindConfigError(f"{where} is longer than {MAX_PATTERN_LEN} characters")
            stars = _wildcard_stars(w)
            if stars > MAX_UNBOUNDED:
                raise KindConfigError(
                    f"{where} has {stars} runs of '*' (at most {MAX_UNBOUNDED}): each one "
                    f"multiplies the work on a name that does not match")
            _src, compiled = compile_pattern(wildcard_regex(w), where)
            return {"wildcard": w}, compiled
        else:
            raise KindConfigError(f"{where} must be a regular expression, or an object with "
                                  f"exactly one key: 'regex' or 'wildcard'")
    if not isinstance(p, str):
        raise KindConfigError(f"{where} must be a string")
    if not p:
        raise KindConfigError(f"{where} is empty (write '.*' to match everything)")
    if len(p) > MAX_PATTERN_LEN:
        raise KindConfigError(f"{where} is longer than {MAX_PATTERN_LEN} characters")
    try:
        compiled = re.compile(p)
        tree = _sre_parse.parse(p)
    except re.error as e:
        raise KindConfigError(f"{where} is not a valid regular expression ({e})") from None
    tally = [0, 0]
    _shape(tree, where, False, tally)
    if tally[0] > MAX_UNBOUNDED:
        raise KindConfigError(
            f"{where} has {tally[0]} unbounded or wide repetitions (at most {MAX_UNBOUNDED}): "
            f"each one multiplies the backtracking on a name that does not match")
    if tally[1] > MAX_CHOICES:
        raise KindConfigError(
            f"{where} has {tally[1]} optional parts and alternations (at most {MAX_CHOICES}): "
            f"each one doubles the backtracking on a name that does not match — split it into "
            f"several patterns")
    return p, compiled


@dataclass(frozen=True)
class RepoPatterns:
    include_repositories: Tuple[_Rule, ...] = ()
    exclude_repositories: Tuple[_Rule, ...] = ()
    include_tags: Tuple[_Rule, ...] = ()
    exclude_tags: Tuple[_Rule, ...] = ()

    def filters_repositories(self) -> bool:
        return bool(self.include_repositories or self.exclude_repositories)

    def filters_tags(self) -> bool:
        return bool(self.include_tags or self.exclude_tags)

    def excluding_repository(self, repo: str) -> Optional[str]:
        """The first exclude.repositories pattern that names ``repo`` (as ``show_rule`` writes
        it), or None."""
        return next((show_rule(src) for src, rx in self.exclude_repositories
                     if rx.fullmatch(repo)), None)

    def source(self) -> dict:
        return {side: {level: [src for src, _ in getattr(self, f"{side}_{level}")]
                       for level in _LEVELS} for side in ("include", "exclude")}


def compile_patterns(d: dict) -> RepoPatterns:
    """``include`` / ``exclude`` from a connector definition → compiled patterns. Every problem is
    a KindConfigError naming the pattern's position (``include.tags[2]``)."""
    got: Dict[str, Tuple[_Rule, ...]] = {}
    for side in ("include", "exclude"):
        block = d.get(side)
        if block is None:
            continue
        if not isinstance(block, dict):
            raise KindConfigError(f'{side} must be an object {{"repositories": [...], "tags": '
                                  f'[...]}}: a bare list is ambiguous between the two')
        unknown = sorted(str(k) for k in block if k not in _LEVELS)
        if unknown:
            raise KindConfigError(f"{side} has unknown key(s) {unknown} (only 'repositories' "
                                  f"and 'tags')")
        for level in _LEVELS:
            pats = block.get(level)
            if pats is None:
                continue
            where = f"{side}.{level}"
            if not isinstance(pats, list):
                raise KindConfigError(f"{where} must be a list of patterns (regular "
                                      f"expressions or wildcards)")
            if len(pats) > MAX_PATTERNS:
                raise KindConfigError(f"{where} may hold at most {MAX_PATTERNS} patterns")
            got[f"{side}_{level}"] = tuple(compile_pattern(p, f"{where}[{i}]")
                                           for i, p in enumerate(pats))
    return RepoPatterns(**got)


class PatternTally:
    """Applies one connector's patterns during one scan and remembers which include patterns
    ever matched, so a pattern that matched nothing is reported rather than silently emptying
    the scan."""

    def __init__(self, patterns: RepoPatterns):
        self.p = patterns
        self.hits: Dict[Tuple[str, int], int] = {}
        self.evaluated = {level: 0 for level in _LEVELS}
        self.dropped = {level: 0 for level in _LEVELS}

    def _keep(self, level: str, subject: str, includes, excludes) -> bool:
        if not includes and not excludes:
            return True
        self.evaluated[level] += 1
        if len(subject) > MAX_SUBJECT_LEN:
            self.dropped[level] += 1
            return False
        included = not includes
        for i, (_src, rx) in enumerate(includes):
            if rx.fullmatch(subject):
                self.hits[(level, i)] = self.hits.get((level, i), 0) + 1
                included = True
        keep = included and not any(rx.fullmatch(subject) for _src, rx in excludes)
        if not keep:
            self.dropped[level] += 1
        return keep

    def keep_repository(self, repo: str) -> bool:
        return self._keep("repositories", repo, self.p.include_repositories,
                          self.p.exclude_repositories)

    def keep_tag(self, repo: str, tag: str) -> bool:
        return self._keep("tags", f"{repo}:{tag}", self.p.include_tags, self.p.exclude_tags)

    def unmatched(self) -> List[str]:
        """``include.<level>[i] '<pattern>'`` for each include pattern that was evaluated against
        at least one name and matched none."""
        out = []
        for level in _LEVELS:
            if not self.evaluated[level]:
                continue
            for i, (src, _rx) in enumerate(getattr(self.p, f"include_{level}")):
                if not self.hits.get((level, i)):
                    out.append(f"include.{level}[{i}] {show_rule(src)}")
        return out


def split_name(name) -> Tuple[str, Optional[str]]:
    """``team/app:v1`` -> (``team/app``, ``v1``); ``team/app`` -> (``team/app``, None). A
    digest reference is refused: patterns never filter an image named by digest."""
    s = str(name or "").strip()
    if not s:
        raise KindConfigError("name is empty: write repository or repository:tag")
    if "@" in s:
        raise KindConfigError("a name with a digest is never filtered by patterns "
                              "(images listed explicitly are scanned as listed)")
    head, _, last = s.rpartition("/")
    tag = None
    if ":" in last:
        last, tag = last.rsplit(":", 1)
        if not tag:
            raise KindConfigError("the tag after ':' is empty")
    repo = f"{head}/{last}" if head else last
    if not OCI.valid_repository(repo):
        raise KindConfigError(f"{repo!r} is not a valid repository path")
    return repo, tag


def _level(subject: str, includes, excludes) -> dict:
    inc = [rule_view(src) for src, rx in includes if rx.fullmatch(subject)]
    exc = [rule_view(src) for src, rx in excludes if rx.fullmatch(subject)]
    if not includes and not excludes:
        return {"subject": subject, "applies": False, "kept": True, "include_matched": [],
                "exclude_matched": [], "why": "no patterns at this level"}
    if exc:
        kept, why = False, "an exclude pattern matched (exclude wins)"
    elif includes and not inc:
        kept, why = False, "no include pattern matched"
    else:
        kept, why = True, ("an include pattern matched" if inc
                           else "no include patterns, and no exclude pattern matched")
    return {"subject": subject, "applies": True, "kept": kept, "include_matched": inc,
            "exclude_matched": exc, "why": why}


def explain(patterns: RepoPatterns, name) -> dict:
    """Whether ``repository[:tag]`` would be kept, level by level, and which patterns matched.
    Pure: it reads nothing. A name with no tag is tested at the repository level only."""
    repo, tag = split_name(name)
    r = _level(repo, patterns.include_repositories, patterns.exclude_repositories)
    t = (_level(f"{repo}:{tag}", patterns.include_tags, patterns.exclude_tags)
         if tag is not None else None)
    return {"repository": repo, "tag": tag, "repository_level": r, "tag_level": t,
            "kept": r["kept"] and (t is None or t["kept"]),
            "rules": ["Repository patterns filter only repositories found by discovery.",
                      "Tag patterns filter listed tags before the newest-N cut.",
                      "Images listed by name are never filtered."]}
