#!/usr/bin/env python3
"""cnapp_ctl.py — ``overwatchctl``, the platform CLI over the hub API (AccuKnox parity P10.2).

A thin client the OPERATOR runs (a laptop, a CI job) against their own hub. Every verb is
one hub route, or a page set of them, and the hub's own RBAC decides what each caller may
do: the CLI adds no permission, no auth scheme and no egress the hub did not already have.
It reaches the hub inbound, the way the overwatch-scan runner posts, and nothing the hub
runs imports it (Section H of tests/test_zero_telemetry.py).

    python3 -m engine.cnapp_ctl --hub-url https://overwatch.local accounts list
    python3 engine/cnapp_ctl.py findings export --org --format sarif -o findings.sarif

Standalone on purpose, like the scan runner: stdlib only and no ``engine.`` import, so the
one file runs by path on a machine that has nothing else of MonitorCloud.

CREDENTIALS (docs/DECISIONS.md, D26)
-----------------------------------
The hub mints no API token today. What a non-browser client can present is what the
deployment's auth mode accepts, and the CLI passes it through unchanged:

* ``CNAPP_AUTH_MODE=idp`` — the operator's identity proxy or injected ``current_principal``
  decides. The CLI sends ``Authorization: Bearer <token>`` (``--auth-header`` /
  ``--auth-scheme`` change the header and the scheme for a proxy that wants another), and
  a client certificate for an mTLS proxy (``--client-cert`` / ``--client-key``). This is
  how the CI ``ingest`` tier works for the scan runner as well.
* ``CNAPP_AUTH_MODE=local`` — the only credential is the browser session cookie, minted by
  ``POST /api/auth/login``. ``overwatchctl login`` signs in with the password (and the
  authenticator code when enrolled) and keeps the session in a 0600 file bound to that
  hub's URL; the file's session is never sent to another hub. (A session given raw in
  ``OW_SESSION`` carries no binding: it goes to whichever hub is configured.) A
  single-sign-on account cannot sign in with a password, and a session lasts twelve hours
  sliding: there is no unattended credential in local mode. D26 records that gap and the
  options for closing it.

The token comes from ``OW_TOKEN`` or a file (``--token-file``, ``OW_TOKEN_FILE``, or the
config file's ``token_file``), never from argv, and a file readable by group or other is
refused on POSIX. No credential is printed, put in an error message or written to a log:
every line the CLI writes goes through one scrubber that holds every secret it was given.

VERBS (each names its route in ``ROUTES``; ``tests/test_ctl.py`` holds the table to the
hub's own route table and drives every verb through the real ``create_app``)
---------------------------------------------------------------------------------------
    whoami                                  GET  /me/visibility
    login | logout                          POST /auth/login | /auth/logout   (local mode)
    accounts list | get ID                  GET  /accounts[/{account_id}]
    scopes list | get UID                   GET  /scopes[/{scope_uid}]
    scan trigger (--account ID... | --all | --scope UID) [--wait]
                                            POST /scans, POST /scopes/{uid}/scans
    scan status JOB [--scope UID] [--wait]  GET  /scans/{job_id}, /scopes/{uid}/scans
    findings export (--account|--scope|--org) [--view issues|catalog]
                    [--format json|csv|sarif] [-o FILE] [--fail-on SEV]
                                            GET  /scopes/{uid}/findings | /catalog, /scopes
    sbom subjects | snapshots | diff | export
                                            GET  /accounts/{id}/sbom/..., /components
    policies list | get ID                  GET  /policies
    rules list | get | apply --kind controls|correlation|workflow|frameworks
                                            GET/POST/PUT the kind's routes (admin to write)
    ingest --account ID FILE                POST /accounts/{id}/ingest
    gate --account ID FILE                  POST /accounts/{id}/ingest/gate

EXIT CODES
----------
    0  success
    1  a FAIL at or above --fail-on (findings export), or the hub's gate blocked (gate)
    2  INCOMPLETE (D5, docs/GUARDRAIL_FAILURE_MODE.md): a 5xx or 429, a timeout, a TLS or
       connection failure, a redirect (refused), an answer over the size cap or not JSON,
       a page that failed in a page set, a list at a cap the hub does not declare, a scope
       never scanned or one the cloud refused (``denied``), a row that is not a finding, a
       scan job that errored or did not finish in --wait-timeout, an upload the hub
       recorded as incomplete, a gate the hub could not verify, a ``rules apply`` that
       stopped part-way (some objects applied, the rest not sent)
    3  authentication or authorisation refused by the hub (401 / 403)
    4  usage: bad arguments or configuration, refused before anything was sent, or a
       request the hub refused as malformed (400 / 409 / 413 / 422)
    5  not found: the hub answered 404 (absent, or outside what you may see: it does not
       say which)
A finding at or above --fail-on in what WAS read is 1 even when the read was incomplete:
the missing part can only add findings, so the block is already decided. Otherwise
anything incomplete is 2, and 0 is a complete read with nothing at or above the floor.

NETWORK
-------
One primitive, confined to one function and pinned by Section H: ``urllib.request`` and
``ssl`` in :func:`_default_request`. HTTPS only (an ``http://`` hub is refused before
anything is sent), TLS verified against the system store or ``--ca-file`` and never
switched off, no redirect followed (a redirect could carry the credential to another
host), a per-operation timeout and a whole-request deadline, and a response-size cap
(an answer over it is refused whole, never parsed in part). The hub URL comes from the
flag, ``OW_HUB_URL`` or the config file: there is NO default host.
"""
from __future__ import annotations

import argparse
import csv
import getpass as _getpass
import hashlib
import io
import json
import math
import os
import re
import stat
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

PROG = "overwatchctl"
VERSION = "1.0.0"

EXIT_OK, EXIT_FINDINGS, EXIT_INCOMPLETE, EXIT_AUTH, EXIT_USAGE, EXIT_NOT_FOUND = 0, 1, 2, 3, 4, 5
EXIT_CODES = {
    EXIT_OK: "success",
    EXIT_FINDINGS: "a FAIL at or above --fail-on, or the hub's gate blocked",
    EXIT_INCOMPLETE: "incomplete or failed evaluation (D5): never a pass",
    EXIT_AUTH: "the hub refused the credential or the role (401/403)",
    EXIT_USAGE: "bad arguments or configuration, or a request the hub refused as malformed",
    EXIT_NOT_FOUND: "the hub answered 404 (absent, or not visible to you)",
}

API_PREFIX = "/api"
#: hub/cnapp_authn_api.SESSION_COOKIE (pinned by tests/test_ctl.py).
SESSION_COOKIE = "overwatch_session"
WORKSPACE_HEADER = "X-Workspace-Id"
#: hub/cnapp_visibility.HEADER / RESTRICTED (P0.4; pinned by tests/test_ctl.py).
VISIBILITY_HEADER = "x-overwatch-visibility"
VISIBILITY_RESTRICTED = "restricted"

DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_TIME = 600.0
DEFAULT_MAX_RESPONSE_MB = 256
DEFAULT_WAIT_TIMEOUT = 3600.0
DEFAULT_POLL_INTERVAL = 15.0
MAX_ERROR_BODY = 64 * 1024
MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_SECRET_FILE_BYTES = 16 * 1024
_CHUNK = 64 * 1024

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
#: engine/aws_live_scanner.SEVERITY_ORDER: --fail-on counts a FAIL at or above the floor.
_SEV_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1, "": 0}
_SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note",
                "INFO": "note"}
_SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0",
                      "INFO": "0.0"}
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_URI = "https://github.com/Krishcalin/AWS-Security-Scanner"

_TOKEN_RE = re.compile(r"^[\x21-\x7e]{8,4096}$")
#: aws_authn.new_session_token is secrets.token_urlsafe: base64url, nothing else.
_SESSION_RE = re.compile(r"^[A-Za-z0-9_\-]{16,512}$")
_ACCOUNT_RE = re.compile(r"^[0-9]{12}$")
_ID_RE = re.compile(r"^[A-Za-z0-9._:@\-]{1,256}$")
_WORKSPACE_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,128}$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9\-]{1,64}$")
_SCHEME_RE = re.compile(r"^[A-Za-z0-9._\-]{0,32}$")
_USERNAME_RE = re.compile(r"^[\x21-\x7e]{1,256}$")
_TOTP_RE = re.compile(r"^[0-9]{6,8}$")
#: Headers --auth-header may not name: the ones the CLI sets itself, and
#: Proxy-Authorization, which urllib moves onto the CONNECT request to an HTTPS proxy, in
#: clear, outside the TLS session the token is meant to travel in.
_RESERVED_HEADERS = {"host", "content-length", "content-type", "transfer-encoding",
                     "connection", "accept", "user-agent", "proxy-authorization",
                     WORKSPACE_HEADER.lower()}
#: Config-file keys. A credential is never one of them: the file names where it is.
_CONFIG_KEYS = {"hub_url", "workspace", "ca_file", "token_file", "session_file",
                "client_cert", "client_key", "auth_header", "auth_scheme", "timeout",
                "max_time", "max_response_mb"}
_CREDENTIAL_KEYS = {"token", "password", "session", "secret", "api_key", "bearer"}
#: C0 and C1 controls (an escape sequence above all) and the Unicode bidirectional
#: overrides, which reorder what a terminal shows without changing what it holds.
_BIDI = "‎‏‪-‮⁦-⁩"
_CONTROL_CHARS = re.compile(f"[\\x00-\\x1f\\x7f-\\x9f{_BIDI}]")
#: In a CSV cell a newline is data (the writer quotes it); every other control character,
#: a carriage return included (it overwrites the line a terminal shows), is not.
_CELL_CONTROL = re.compile(f"[\\x00-\\x09\\x0b-\\x1f\\x7f-\\x9f{_BIDI}]")
_CSV_FORMULA = ("=", "+", "-", "@", "\t", "\r")


# ═══════════════════════════════════════════════════════════════════════════════
#  The route table: every hub route the CLI calls
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass(frozen=True)
class Route:
    """One hub route, in the template FastAPI registers it under (below ``/api``).

    ``cap`` is a row limit the hub applies WITHOUT declaring it in the answer. A list that
    comes back with ``cap`` rows may be cut short, and the CLI says so and exits 2 rather
    than presenting it as everything. ``cap_source`` names where the hub sets it, and a
    test reads that default from the hub so the two cannot drift apart."""
    method: str
    path: str
    cap: Optional[int] = None
    cap_source: str = ""


ROUTES: Dict[str, Route] = {
    "me.visibility": Route("GET", "/me/visibility"),
    "auth.login": Route("POST", "/auth/login"),
    "auth.logout": Route("POST", "/auth/logout"),
    "accounts.list": Route("GET", "/accounts"),
    "accounts.get": Route("GET", "/accounts/{account_id}"),
    "scopes.list": Route("GET", "/scopes"),
    "scopes.get": Route("GET", "/scopes/{scope_uid}"),
    "scans.trigger": Route("POST", "/scans"),
    "scans.get": Route("GET", "/scans/{job_id}"),
    "scope_scans.trigger": Route("POST", "/scopes/{scope_uid}/scans"),
    "scope_scans.list": Route("GET", "/scopes/{scope_uid}/scans", cap=50,
                              cap_source="hub.cnapp_scopes.ScopeStore.list_scans(limit)"),
    "findings.issues": Route("GET", "/scopes/{scope_uid}/findings"),
    "findings.catalog": Route("GET", "/scopes/{scope_uid}/catalog"),
    "sbom.subjects": Route("GET", "/accounts/{account_id}/sbom/subjects"),
    "sbom.snapshots": Route("GET", "/accounts/{account_id}/sbom/snapshots", cap=200,
                            cap_source="store.aws_state.StateStore.list_sbom_snapshots(limit)"),
    "sbom.diff": Route("GET", "/accounts/{account_id}/sbom/diff"),
    "sbom.components": Route("GET", "/accounts/{account_id}/components", cap=5000,
                             cap_source="store.aws_state.StateStore.list_components(limit)"),
    "policies.list": Route("GET", "/policies"),
    "controls.list": Route("GET", "/controls"),
    "controls.create": Route("POST", "/controls"),
    "controls.update": Route("PUT", "/controls/{control_id}"),
    "correlation.list": Route("GET", "/correlation-rules"),
    "correlation.get": Route("GET", "/correlation-rules/{rule_id}"),
    "correlation.create": Route("POST", "/correlation-rules"),
    "correlation.update": Route("PUT", "/correlation-rules/{rule_id}"),
    "workflow.list": Route("GET", "/workflow/rules"),
    "workflow.get": Route("GET", "/workflow/rules/{rule_id}"),
    "workflow.create": Route("POST", "/workflow/rules"),
    "workflow.update": Route("PUT", "/workflow/rules/{rule_id}"),
    "frameworks.list": Route("GET", "/compliance/custom-frameworks"),
    "frameworks.get": Route("GET", "/compliance/custom-frameworks/{framework_id}"),
    "frameworks.create": Route("POST", "/compliance/custom-frameworks"),
    "frameworks.update": Route("PUT", "/compliance/custom-frameworks/{framework_id}"),
    "ingest": Route("POST", "/accounts/{account_id}/ingest"),
    "gate": Route("POST", "/accounts/{account_id}/ingest/gate"),
}


@dataclass(frozen=True)
class RuleKind:
    """A rule-shaped object the hub lets an admin author: list, get, create, update.
    ``get`` is None where the hub has no route for one object, and it is read from the
    list instead."""
    list: str
    get: Optional[str]
    create: str
    update: str
    id_param: str


RULE_KINDS: Dict[str, RuleKind] = {
    "controls": RuleKind("controls.list", None, "controls.create", "controls.update",
                         "control_id"),
    "correlation": RuleKind("correlation.list", "correlation.get", "correlation.create",
                            "correlation.update", "rule_id"),
    "workflow": RuleKind("workflow.list", "workflow.get", "workflow.create", "workflow.update",
                         "rule_id"),
    "frameworks": RuleKind("frameworks.list", "frameworks.get", "frameworks.create",
                           "frameworks.update", "framework_id"),
}
#: Fields the hub sets on an object it returns. ``rules apply`` drops them so the output
#: of ``rules get`` can be edited and applied back.
_SERVER_FIELDS = ("id", "workspace_id", "created_by", "created_at", "updated_at",
                  "match_count", "accounts_matched", "warnings")

#: Every leaf verb and the routes it may call. tests/test_ctl.py walks the parser and this
#: table together, so a verb cannot be added without naming its routes here.
VERB_ROUTES: Dict[Tuple[str, ...], Tuple[str, ...]] = {
    ("whoami",): ("me.visibility",),
    ("login",): ("auth.login",),
    ("logout",): ("auth.logout",),
    ("accounts", "list"): ("accounts.list",),
    ("accounts", "get"): ("accounts.get",),
    ("scopes", "list"): ("scopes.list",),
    ("scopes", "get"): ("scopes.get",),
    ("scan", "trigger"): ("scans.trigger", "scans.get", "scope_scans.trigger",
                          "scope_scans.list"),
    ("scan", "status"): ("scans.get", "scope_scans.list"),
    ("findings", "export"): ("scopes.list", "findings.issues", "findings.catalog"),
    ("sbom", "subjects"): ("sbom.subjects",),
    ("sbom", "snapshots"): ("sbom.snapshots",),
    ("sbom", "diff"): ("sbom.diff",),
    ("sbom", "export"): ("sbom.components",),
    ("policies", "list"): ("policies.list",),
    ("policies", "get"): ("policies.list",),
    ("rules", "list"): tuple(k.list for k in RULE_KINDS.values()),
    ("rules", "get"): tuple(r for k in RULE_KINDS.values() for r in (k.list, k.get) if r),
    ("rules", "apply"): tuple(r for k in RULE_KINDS.values() for r in (k.create, k.update)),
    ("ingest",): ("ingest",),
    ("gate",): ("gate",),
}


# ═══════════════════════════════════════════════════════════════════════════════
#  Errors, responses and the transport
# ═══════════════════════════════════════════════════════════════════════════════
class CtlError(Exception):
    """A verb cannot finish. ``code`` is the exit code; ``message`` never holds a
    credential (and is scrubbed again before it is printed)."""

    def __init__(self, code: int, message: str, *, detail: Any = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail


class TransportError(Exception):
    """The request got no answer to judge. Its message names the cause, never a header."""


@dataclass
class Response:
    status: int
    headers: Dict[str, List[str]]
    body: bytes

    def header(self, name: str) -> Optional[str]:
        vals = self.headers.get(name.lower()) or []
        return vals[0] if vals else None


def _default_request(method: str, url: str, headers: Mapping[str, str],
                     body: Optional[bytes], *, cafile: Optional[str],
                     client_cert: Optional[Tuple[str, str]], timeout: float,
                     max_time: float, max_bytes: int) -> Response:
    """THE ONLY NETWORK CALL. One request to the operator's hub: HTTPS only (re-checked
    here), TLS verified against the system store or the operator's CA file, NO redirect
    followed (a 3xx comes back as its status: a redirect could carry the credential to
    another host), ``timeout`` on every socket operation and ``max_time`` on the whole
    request, and an answer larger than ``max_bytes`` refused whole rather than cut."""
    import ssl                                         # noqa: PLC0415 - confined (Section H)
    import urllib.request                              # noqa: PLC0415 - confined (Section H)
    if urllib.parse.urlsplit(url).scheme != "https":
        raise TransportError("refusing a non-https hub URL")
    try:
        ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
        if client_cert:
            ctx.load_cert_chain(client_cert[0], client_cert[1])
    except (OSError, ssl.SSLError, ValueError) as e:
        raise TransportError(f"the TLS configuration could not be loaded ({type(e).__name__})") \
            from None

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):    # noqa: D401
            return None                                # → HTTPError(3xx): never followed

    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())
    req = urllib.request.Request(url, data=body, method=method, headers=dict(headers))
    deadline = time.monotonic() + max_time

    def headers_of(msg) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {}
        for k, v in (msg.items() if msg is not None else ()):
            out.setdefault(k.lower(), []).append(v)
        return out

    def drain(fp, limit: int) -> bytes:
        chunks, total = [], 0
        while True:
            if time.monotonic() > deadline:
                raise TransportError(f"the hub did not finish answering within {max_time:g}s")
            chunk = fp.read(min(_CHUNK, limit + 1 - total))
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise TransportError(f"the hub's answer is larger than {limit} bytes; none of "
                                     f"it was used (raise --max-response-mb)")

    box: Dict[str, Any] = {}

    def exchange() -> Response:
        try:
            with opener.open(req, timeout=timeout) as resp:
                hdrs = headers_of(resp.headers)
                declared = (hdrs.get("content-length") or ["0"])[0]
                if declared.isdigit() and int(declared) > max_bytes:
                    raise TransportError(f"the hub's answer is larger than {max_bytes} bytes; "
                                         f"none of it was used (raise --max-response-mb)")
                return Response(resp.status, hdrs, drain(resp, max_bytes))
        except urllib.error.HTTPError as e:            # a status the caller judges
            try:
                data = e.read(MAX_ERROR_BODY)
            except Exception:                          # noqa: BLE001 - the body is best effort
                data = b""
            return Response(e.code, headers_of(e.headers), data or b"")
        except TransportError:
            raise
        except urllib.error.URLError as e:
            reason = e.reason
            if isinstance(reason, ssl.SSLError):
                why = getattr(reason, "verify_message", None) or getattr(reason, "reason", None)
                raise TransportError(f"TLS verification failed "
                                     f"({why or type(reason).__name__})") from None
            if isinstance(reason, TimeoutError):
                raise TransportError(f"timed out after {timeout:g}s") from None
            raise TransportError(f"could not reach the hub ({type(reason).__name__})") from None
        except TimeoutError:
            raise TransportError(f"timed out after {timeout:g}s") from None
        except ssl.SSLError as e:
            raise TransportError(f"TLS failed ({type(e).__name__})") from None
        except Exception as e:                         # noqa: BLE001 - a reset, a short read
            raise TransportError(f"the connection failed ({type(e).__name__})") from None

    def worker() -> None:
        try:
            box["result"] = exchange()
        except TransportError as e:
            box["error"] = e

    # max_time is a deadline on the WHOLE request: connect, handshake, headers and body.
    # The socket timeout bounds one operation, and a peer that sends one byte per
    # operation (a slow proxy, a broken load balancer) would otherwise hold a CI gate for
    # as long as it likes. The request runs on a daemon thread the CLI stops waiting for.
    t = threading.Thread(target=worker, name="overwatchctl-request", daemon=True)
    t.start()
    t.join(max_time)
    if t.is_alive():
        # Abandoned, not closed: closing a buffered response another thread is reading
        # blocks on that reader's lock, which is the wait this deadline exists to end. The
        # daemon thread dies with the process.
        raise TransportError(f"the hub did not finish answering within {max_time:g}s "
                             "(--max-time)")
    if "error" in box:
        raise box["error"]
    if "result" not in box:
        raise TransportError("the request ended without an answer")
    return box["result"]


# ═══════════════════════════════════════════════════════════════════════════════
#  Context: streams, the scrubber, notices
# ═══════════════════════════════════════════════════════════════════════════════
def _printable(text: str) -> str:
    """One line, no terminal control sequence: hub-supplied text (an error detail, a name)
    is shown, never interpreted."""
    return _CONTROL_CHARS.sub("?", str(text))


@dataclass
class Ctx:
    env: Dict[str, str]
    out: Any
    err: Any
    stdin: Any
    transport: Callable[..., Response]
    sleep: Callable[[float], None]
    clock: Callable[[], float]
    getpass: Callable[[str], str]
    secrets: List[str] = field(default_factory=list)
    said: set = field(default_factory=set)
    restricted: bool = False

    def secret(self, value: Optional[str]) -> None:
        """Remember a secret, and the form JSON gives it (a quote or a backslash in it
        is escaped), so the scrubber finds it in either."""
        for form in (value, json.dumps(value)[1:-1] if value else None):
            if form and form not in self.secrets:
                self.secrets.append(form)

    def scrub(self, text: str) -> str:
        for s in sorted(self.secrets, key=len, reverse=True):
            text = text.replace(s, "[redacted]")
        return text

    def say(self, message: str) -> None:
        self.err.write(self.scrub(_printable(message)) + "\n")

    def notice(self, message: str) -> None:
        if message not in self.said:
            self.said.add(message)
            self.say("notice: " + message)

    def emit(self, data: Any) -> None:
        """JSON to stdout. ASCII-escaped, so no hub-supplied byte reaches the terminal raw."""
        self.out.write(self.scrub(json.dumps(data, indent=2, ensure_ascii=True)) + "\n")


# ═══════════════════════════════════════════════════════════════════════════════
#  Settings and credentials
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass
class Settings:
    base: str                                # scheme, host, port, path prefix; no trailing /
    origin: str                              # what a stored session is bound to
    workspace: Optional[str]
    cafile: Optional[str]
    client_cert: Optional[Tuple[str, str]]
    auth: Dict[str, str]                     # the credential headers (may be empty)
    credential: str                          # token | session | client-certificate | none
    session_path: Optional[str]              # the session FILE in use, if any
    timeout: float
    max_time: float
    max_bytes: int


def _config_dir(env: Mapping[str, str]) -> Optional[str]:
    if env.get("XDG_CONFIG_HOME"):
        return os.path.join(env["XDG_CONFIG_HOME"], "overwatch")
    if os.name == "nt" and env.get("APPDATA"):
        return os.path.join(env["APPDATA"], "overwatch")
    home = env.get("HOME") or env.get("USERPROFILE")
    return os.path.join(home, ".config", "overwatch") if home else None


def default_session_path(env: Mapping[str, str]) -> Optional[str]:
    d = _config_dir(env)
    return os.path.join(d, "session") if d else None


def _opt(args, name: str, env: Mapping[str, str], env_name: Optional[str],
         cfg: Mapping[str, Any]):
    """flag > environment > config file."""
    v = getattr(args, name, None)
    if v is not None:
        return v
    if env_name and env.get(env_name):
        return env[env_name]
    return cfg.get(name)


def _load_config(args, env: Mapping[str, str]) -> Dict[str, Any]:
    path = getattr(args, "config", None) or env.get("OW_CONFIG")
    explicit = bool(path)
    if not path:
        d = _config_dir(env)
        path = os.path.join(d, "overwatchctl.json") if d else None
    if not path or not os.path.exists(path):
        if explicit:
            raise CtlError(EXIT_USAGE, "the config file given does not exist (its name is "
                                       "not shown)")
        return {}
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_INPUT_BYTES + 1)
        cfg = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as e:
        raise CtlError(EXIT_USAGE, f"the config file {path} is not readable JSON "
                                   f"({type(e).__name__})") from None
    if not isinstance(cfg, dict):
        raise CtlError(EXIT_USAGE, f"the config file {path} must hold a JSON object")
    held = sorted(k for k in cfg if str(k).lower() in _CREDENTIAL_KEYS)
    if held:
        raise CtlError(EXIT_USAGE, f"the config file {path} holds a credential ({held[0]}). A "
                                   "credential must not be in that file. Name a 0600 file with "
                                   "token_file, or set OW_TOKEN")
    unknown = sorted(set(cfg) - _CONFIG_KEYS)
    if unknown:
        raise CtlError(EXIT_USAGE, f"the config file {path} has unknown key(s) {unknown}; "
                                   f"known: {sorted(_CONFIG_KEYS)}")
    return cfg


def validate_hub_url(url: str) -> Tuple[str, str]:
    """(base, origin) or CtlError(EXIT_USAGE). HTTPS only, a host, optionally a port and a
    path prefix; no credentials, query or fragment in the URL."""
    parts = urllib.parse.urlsplit(url or "")
    if parts.scheme != "https":
        raise CtlError(EXIT_USAGE, "the hub URL must be https:// (a credential is never "
                                   "sent without encryption)")
    if not parts.hostname or parts.username or parts.password or parts.query \
            or parts.fragment:
        raise CtlError(EXIT_USAGE, "the hub URL must name a host (optionally a port and a "
                                   "path) with no credentials, query or fragment")
    try:
        port = parts.port or 443
    except ValueError:
        raise CtlError(EXIT_USAGE, "the hub URL's port is not a number") from None
    path = parts.path.rstrip("/")
    base = f"https://{parts.netloc}{path}"
    return base, f"https://{parts.hostname.lower()}:{port}{path}"


def _private_file(path: str, what: str) -> str:
    """Read a credential file: a regular file, not readable by group or other on POSIX."""
    try:
        st = os.stat(path)
    except OSError:
        # The path is NOT echoed: a file that does not exist may be a token pasted where
        # its file name belongs, and this message goes to a CI log.
        raise CtlError(EXIT_USAGE, f"the {what} file given does not exist or cannot be "
                                   "read (its name is not shown)") from None
    if not stat.S_ISREG(st.st_mode):
        raise CtlError(EXIT_USAGE, f"the {what} file {path} is not a regular file")
    if os.name == "posix" and st.st_mode & 0o077:
        raise CtlError(EXIT_USAGE, f"the {what} file {path} is readable by group or other "
                                   f"(mode {stat.S_IMODE(st.st_mode):o}); chmod 600 it")
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_SECRET_FILE_BYTES + 1)
    except OSError:
        raise CtlError(EXIT_USAGE, f"the {what} file {path} cannot be read") from None
    if len(raw) > MAX_SECRET_FILE_BYTES:
        raise CtlError(EXIT_USAGE, f"the {what} file {path} is too large to be a credential")
    try:
        return raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise CtlError(EXIT_USAGE, f"the {what} file {path} is not UTF-8 text") from None


def _read_session_file(ctx: Ctx, path: str, origin: str) -> str:
    text = _private_file(path, "session")
    try:
        rec = json.loads(text)
    except ValueError:
        raise CtlError(EXIT_USAGE, f"the session file {path} is not one overwatchctl "
                                   f"wrote; run `{PROG} login` again") from None
    if not isinstance(rec, dict) or not isinstance(rec.get("session"), str):
        raise CtlError(EXIT_USAGE, f"the session file {path} is not one overwatchctl wrote")
    ctx.secret(rec["session"])
    if rec.get("hub") != origin:
        # A session is a credential for ONE hub. Sending it to whatever URL is configured
        # now would hand hub A's session to hub B.
        raise CtlError(EXIT_USAGE, f"the stored session belongs to another hub "
                                   f"({_printable(rec.get('hub'))}); run `{PROG} login` "
                                   "against this one, or pass --session-file")
    if not _SESSION_RE.match(rec["session"]):
        raise CtlError(EXIT_USAGE, f"the session file {path} holds a malformed session")
    return rec["session"]


def resolve_settings(ctx: Ctx, args, *, credentials: bool = True) -> Settings:
    """The hub, the transport settings and the credential headers. ``credentials=False``
    (``login``) reads no token and no stored session: signing in to a new hub must not
    trip over, or send, the session kept for another."""
    env = ctx.env
    cfg = _load_config(args, env)
    hub_url = _opt(args, "hub_url", env, "OW_HUB_URL", cfg)
    if not hub_url:
        raise CtlError(EXIT_USAGE, "no hub URL: pass --hub-url, set OW_HUB_URL or put hub_url "
                                   "in the config file (there is no default host)")
    base, origin = validate_hub_url(str(hub_url))
    workspace = _opt(args, "workspace", env, "OW_WORKSPACE", cfg)
    if workspace is not None and not _WORKSPACE_RE.match(str(workspace)):
        raise CtlError(EXIT_USAGE, "the workspace id must be 1-128 characters of "
                                   "[A-Za-z0-9._:-]")
    cafile = _opt(args, "ca_file", env, "OW_HUB_CA_FILE", cfg)
    if cafile and not os.path.isfile(cafile):
        raise CtlError(EXIT_USAGE, "the CA file given does not exist (its name is not "
                                   "shown)")

    def number(name: str, default: float, *, integer: bool = False):
        v = _opt(args, name, env, None, cfg)
        if v is None:
            return default
        try:
            n = int(v) if integer else float(v)
        except (TypeError, ValueError):
            raise CtlError(EXIT_USAGE, f"{name} must be a number") from None
        if not math.isfinite(n) or n <= 0:                # nan would never time out
            raise CtlError(EXIT_USAGE, f"{name} must be a positive number")
        return n

    timeout = number("timeout", DEFAULT_TIMEOUT)
    max_time = number("max_time", DEFAULT_MAX_TIME)
    max_bytes = number("max_response_mb", DEFAULT_MAX_RESPONSE_MB, integer=True) * 1024 * 1024

    # ── the client certificate (an mTLS proxy) ──
    cert = _opt(args, "client_cert", env, "OW_CLIENT_CERT", cfg)
    key = _opt(args, "client_key", env, "OW_CLIENT_KEY", cfg)
    client_cert = None
    if cert or key:
        if not (cert and key):
            raise CtlError(EXIT_USAGE, "--client-cert and --client-key must be given together")
        if not os.path.isfile(cert):
            raise CtlError(EXIT_USAGE, "the client certificate given does not exist (its "
                                       "name is not shown)")
        _private_file(key, "client key")               # 0600 on POSIX, like a token file
        client_cert = (str(cert), str(key))

    # ── the bearer token (idp mode) ──
    header = _opt(args, "auth_header", env, "OW_AUTH_HEADER", cfg) or "Authorization"
    scheme = _opt(args, "auth_scheme", env, "OW_AUTH_SCHEME", cfg)
    scheme = "Bearer" if scheme is None else str(scheme)
    if not _HEADER_NAME_RE.match(str(header)) or str(header).lower() in _RESERVED_HEADERS:
        raise CtlError(EXIT_USAGE, f"--auth-header must be a header name the CLI does not set "
                                   f"itself (not {sorted(_RESERVED_HEADERS)})")
    if not _SCHEME_RE.match(scheme):
        raise CtlError(EXIT_USAGE, "--auth-scheme must be a single word (or empty to send "
                                   "the token alone)")
    token = None
    token_file = getattr(args, "token_file", None)
    if not credentials:
        return Settings(base=base, origin=origin, workspace=workspace, cafile=cafile,
                        client_cert=client_cert, auth={},
                        credential="client-certificate" if client_cert else "none",
                        session_path=None, timeout=timeout, max_time=max_time,
                        max_bytes=int(max_bytes))
    if token_file:
        token = _private_file(token_file, "token")
    elif env.get("OW_TOKEN"):
        token = env["OW_TOKEN"].strip()
    else:
        tf = env.get("OW_TOKEN_FILE") or cfg.get("token_file")
        if tf:
            token = _private_file(str(tf), "token")
    ctx.secret(token)

    auth: Dict[str, str] = {}
    credential, session_path = "none", None
    if token:
        if not _TOKEN_RE.match(token):
            raise CtlError(EXIT_USAGE, "the token is malformed (printable ASCII, no "
                                       "whitespace, 8-4096 characters)")
        auth[str(header)] = f"{scheme} {token}" if scheme else token
        credential = "token"
    else:
        # ── the session (local mode) ──
        session = None
        sf = getattr(args, "session_file", None)
        if sf:
            session, session_path = _read_session_file(ctx, sf, origin), sf
        elif env.get("OW_SESSION"):
            session = env["OW_SESSION"].strip()
            ctx.secret(session)
            if not _SESSION_RE.match(session):
                raise CtlError(EXIT_USAGE, "OW_SESSION is not a session token")
        else:
            sf = env.get("OW_SESSION_FILE") or cfg.get("session_file")
            if sf:
                session, session_path = _read_session_file(ctx, str(sf), origin), str(sf)
            else:
                dp = default_session_path(env)
                if dp and os.path.exists(dp):
                    session, session_path = _read_session_file(ctx, dp, origin), dp
        if session:
            auth["Cookie"] = f"{SESSION_COOKIE}={session}"
            credential = "session"
        elif client_cert:
            credential = "client-certificate"
    if credential == "none":
        raise CtlError(EXIT_USAGE, "no credential: set OW_TOKEN or --token-file (the token "
                                   "your identity proxy accepts), pass --client-cert/"
                                   f"--client-key, or run `{PROG} login` (local sign-in)")
    return Settings(base=base, origin=origin, workspace=workspace, cafile=cafile,
                    client_cert=client_cert, auth=auth, credential=credential,
                    session_path=session_path, timeout=timeout, max_time=max_time,
                    max_bytes=int(max_bytes))


# ═══════════════════════════════════════════════════════════════════════════════
#  The hub client
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass
class Answer:
    status: int
    data: Any
    headers: Dict[str, List[str]]
    path: str


_PATH_PARAM = re.compile(r"\{([a-z_]+)\}")


def _fill(template: str, params: Mapping[str, str]) -> str:
    def one(m):
        name = m.group(1)
        value = params.get(name)
        if value is None:
            raise CtlError(EXIT_USAGE, f"missing {name}")
        value = str(value)
        ok = _ACCOUNT_RE.match(value) if name == "account_id" else \
            (_ID_RE.match(value) and value not in (".", ".."))
        if not ok:
            raise CtlError(EXIT_USAGE, f"{name} {_printable(value)!r} is not a valid id"
                                       + (" (12 digits)" if name == "account_id" else ""))
        return urllib.parse.quote(value, safe="")
    return _PATH_PARAM.sub(one, template)


def _detail(body: bytes) -> Tuple[str, Any]:
    """(a short printable message, the raw detail) from a hub error body."""
    try:
        d = json.loads(body.decode("utf-8")).get("detail")
    except (ValueError, AttributeError, UnicodeDecodeError):
        return "", None
    if isinstance(d, str):
        msg = d
    elif isinstance(d, dict):
        msg = str(d.get("message") or d.get("error") or "")
    elif isinstance(d, list) and d and isinstance(d[0], dict):
        loc = ".".join(str(x) for x in d[0].get("loc") or [])
        msg = f"{loc}: {d[0].get('msg', '')}".strip(": ")
    else:
        msg = ""
    msg = _printable(msg)
    return (msg if len(msg) <= 300 else msg[:297] + "..."), d


class Hub:
    def __init__(self, ctx: Ctx, settings: Settings):
        self.ctx, self.s = ctx, settings

    def call(self, key: str, *, params: Optional[Mapping[str, str]] = None,
             query: Optional[Mapping[str, Any]] = None, body: Any = None,
             auth: bool = True) -> Answer:
        route = ROUTES[key]
        path = API_PREFIX + _fill(route.path, params or {})
        q = {k: ("true" if v is True else "false" if v is False else str(v))
             for k, v in (query or {}).items() if v is not None}
        url = self.s.base + path + ("?" + urllib.parse.urlencode(q) if q else "")
        shown = f"{route.method} {path}"
        headers = {"Accept": "application/json", "User-Agent": f"{PROG}/{VERSION}"}
        if self.s.workspace:
            headers[WORKSPACE_HEADER] = self.s.workspace
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if auth:
            headers.update(self.s.auth)
        try:
            resp = self.ctx.transport(route.method, url, headers, data, cafile=self.s.cafile,
                                      client_cert=self.s.client_cert, timeout=self.s.timeout,
                                      max_time=self.s.max_time, max_bytes=self.s.max_bytes)
        except TransportError as e:
            raise CtlError(EXIT_INCOMPLETE, f"{shown}: {e}") from None
        if (resp.header(VISIBILITY_HEADER) or "").strip().lower() == VISIBILITY_RESTRICTED:
            self.ctx.restricted = True
            self.ctx.notice(
                "the hub restricted this answer to your visibility groups "
                f"(X-OverWatch-Visibility: restricted): it is a SUBSET of workspace "
                f"{self.s.workspace or '(default)'}, not all of it")
        st = resp.status
        if 300 <= st < 400:
            target = urllib.parse.urlsplit(resp.header("location") or "").hostname
            raise CtlError(EXIT_INCOMPLETE, f"{shown}: the hub answered with a redirect"
                                            f"{' to ' + target if target else ''} (HTTP {st}); "
                                            "redirects are never followed")
        if not 200 <= st < 300:
            msg, raw = _detail(resp.body)
            tail = f": {msg}" if msg else ""
            if st == 401:
                raise CtlError(EXIT_AUTH, f"{shown}: the hub did not accept the credential "
                                          f"(HTTP 401){tail}", detail=raw)
            if st == 403:
                raise CtlError(EXIT_AUTH, f"{shown}: refused (HTTP 403){tail}", detail=raw)
            if st == 404:
                raise CtlError(EXIT_NOT_FOUND, f"{shown}: not found (HTTP 404){tail}",
                               detail=raw)
            if st in (400, 409, 413, 422):
                raise CtlError(EXIT_USAGE, f"{shown}: the hub refused the request "
                                           f"(HTTP {st}){tail}", detail=raw)
            raise CtlError(EXIT_INCOMPLETE, f"{shown}: the hub could not answer "
                                            f"(HTTP {st}){tail}", detail=raw)
        parsed = None
        if resp.body:
            try:
                parsed = json.loads(resp.body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                raise CtlError(EXIT_INCOMPLETE, f"{shown}: the hub's answer is not JSON "
                                                f"(HTTP {st}); is the hub URL the console's "
                                                "URL?") from None
        return Answer(st, parsed, resp.headers, shown)


def _as_list(a: Answer) -> List[Any]:
    if not isinstance(a.data, list):
        raise CtlError(EXIT_INCOMPLETE, f"{a.path}: expected a list, the hub answered "
                                        f"{type(a.data).__name__}")
    return a.data


def _as_dict(a: Answer) -> Dict[str, Any]:
    if not isinstance(a.data, dict):
        raise CtlError(EXIT_INCOMPLETE, f"{a.path}: expected an object, the hub answered "
                                        f"{type(a.data).__name__}")
    return a.data


def _at_cap(ctx: Ctx, key: str, rows: Sequence[Any], what: str) -> bool:
    """True (and says so) when a list came back at a cap the hub does not declare."""
    cap = ROUTES[key].cap
    if cap is not None and len(rows) >= cap:
        ctx.notice(f"{what}: the hub returned {len(rows)} rows, which is its limit for this "
                   f"route ({cap}) and the answer does not say whether more exist; treat it "
                   "as possibly truncated")
        return True
    return False


# ═══════════════════════════════════════════════════════════════════════════════
#  Files
# ═══════════════════════════════════════════════════════════════════════════════
def _write_private(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` atomically, mode 0600: a temporary file in the same
    directory, then a rename, so a reader never sees half a file. The temporary file is
    made by ``mkstemp`` (a random name, O_EXCL, mode 0600), so nothing planted in a shared
    directory beforehand can be truncated, followed or raced."""
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", suffix=".tmp", dir=d)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _write_output(ctx: Ctx, dest: str, text: str) -> None:
    text = ctx.scrub(text)          # a credential the hub reflected back stays out of it too
    if dest == "-":
        ctx.out.write(text)
        if not text.endswith("\n"):
            ctx.out.write("\n")
        return
    try:
        _write_private(dest, text.encode("utf-8"))
    except OSError as e:
        raise CtlError(EXIT_USAGE, f"cannot write {dest} ({type(e).__name__})") from None


def _read_json_file(ctx: Ctx, path: str, what: str):
    try:
        if path == "-":
            raw = ctx.stdin.buffer.read(MAX_INPUT_BYTES + 1) if hasattr(ctx.stdin, "buffer") \
                else ctx.stdin.read(MAX_INPUT_BYTES + 1)
        else:
            with open(path, "rb") as fh:
                raw = fh.read(MAX_INPUT_BYTES + 1)
    except OSError as e:
        raise CtlError(EXIT_USAGE, f"cannot read {what} {path} ({type(e).__name__})") from None
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if len(raw) > MAX_INPUT_BYTES:
        raise CtlError(EXIT_USAGE, f"{what} {path} is larger than {MAX_INPUT_BYTES} bytes")
    try:
        return json.loads(raw.decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError):
        raise CtlError(EXIT_USAGE, f"{what} {path} is not JSON") from None


# ═══════════════════════════════════════════════════════════════════════════════
#  Verbs
# ═══════════════════════════════════════════════════════════════════════════════
def _iso(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def cmd_whoami(ctx: Ctx, args, hub: Hub) -> int:
    a = hub.call("me.visibility")
    ctx.emit({**_as_dict(a), "credential": hub.s.credential, "hub": hub.s.origin})
    return EXIT_OK


def cmd_login(ctx: Ctx, args) -> int:
    s = resolve_settings(ctx, args, credentials=False)
    hub = Hub(ctx, s)
    username = getattr(args, "username", None) or ctx.env.get("OW_USERNAME")
    if not username or not _USERNAME_RE.match(username):
        raise CtlError(EXIT_USAGE, "pass --username (or set OW_USERNAME)")
    totp = ""
    if getattr(args, "password_stdin", False):
        lines = ctx.stdin.read(8192).splitlines()
        password = lines[0] if lines else ""
        totp = lines[1].strip() if len(lines) > 1 else ""
    else:
        password = ctx.getpass("password: ")
    ctx.secret(password)
    if not password:
        raise CtlError(EXIT_USAGE, "no password given")
    body = {"username": username, "password": password}
    if totp:
        if not _TOTP_RE.match(totp):
            raise CtlError(EXIT_USAGE, "the authenticator code must be 6-8 digits")
        body["totp_code"] = totp
    try:
        a = hub.call("auth.login", body=body, auth=False)
    except CtlError as e:
        d = e.detail if isinstance(e.detail, dict) else {}
        if e.code == EXIT_AUTH and d.get("error") == "totp_required" and not totp:
            code = ("" if getattr(args, "password_stdin", False)
                    else ctx.getpass("authenticator code: ").strip())
            if not _TOTP_RE.match(code):
                raise CtlError(EXIT_AUTH, "this account needs its authenticator code "
                                          "(with --password-stdin, put it on the second "
                                          "line)") from None
            body["totp_code"] = code
            a = hub.call("auth.login", body=body, auth=False)
        elif e.code == EXIT_AUTH and d.get("error") == "sso_required":
            raise CtlError(EXIT_AUTH, "this account signs in with single sign-on and has no "
                                      "password sign-in; the hub issues no API token yet "
                                      "(docs/DECISIONS.md D26)") from None
        elif e.code == EXIT_NOT_FOUND:
            raise CtlError(EXIT_NOT_FOUND, "this hub has no local sign-in (it runs "
                                           "CNAPP_AUTH_MODE=idp): use the token your "
                                           "identity proxy accepts (OW_TOKEN)") from None
        else:
            raise
    session = None
    for raw in a.headers.get("set-cookie") or []:
        name, _, rest = raw.partition("=")
        if name.strip() == SESSION_COOKIE:
            session = rest.split(";", 1)[0].strip()
    ctx.secret(session)
    if not session or not _SESSION_RE.match(session):
        raise CtlError(EXIT_INCOMPLETE, "the hub accepted the sign-in but set no session "
                                        "cookie")
    path = getattr(args, "session_file", None) or default_session_path(ctx.env)
    if not path:
        raise CtlError(EXIT_USAGE, "no place to keep the session: pass --session-file")
    rec = {"hub": s.origin, "session": session, "username": username,
           "created_at": int(ctx.clock())}
    try:
        _write_private(path, json.dumps(rec).encode("utf-8"))
    except OSError as e:
        raise CtlError(EXIT_USAGE, f"cannot write the session file {path} "
                                   f"({type(e).__name__})") from None
    me = a.data if isinstance(a.data, dict) else {}
    if me.get("must_change_password"):
        ctx.notice("this account must change its password; do it in the console")
    ctx.emit({"username": me.get("username", username), "hub": s.origin,
              "memberships": me.get("memberships", {}),
              "is_superadmin": bool(me.get("is_superadmin")), "session_file": path})
    return EXIT_OK


def cmd_logout(ctx: Ctx, args, hub: Hub) -> int:
    if hub.s.credential != "session":
        raise CtlError(EXIT_USAGE, "logout ends a local sign-in session, and none is in use")
    hub.call("auth.logout", body={})
    removed = False
    if hub.s.session_path and os.path.exists(hub.s.session_path):
        os.unlink(hub.s.session_path)
        removed = True
    ctx.emit({"logged_out": True, "session_file_removed": removed})
    return EXIT_OK


def cmd_accounts_list(ctx: Ctx, args, hub: Hub) -> int:
    a = hub.call("accounts.list", query={"onboarding_status": args.status,
                                         "health": args.health})
    ctx.emit(_as_list(a))
    return EXIT_OK


def cmd_accounts_get(ctx: Ctx, args, hub: Hub) -> int:
    ctx.emit(_as_dict(hub.call("accounts.get", params={"account_id": args.account_id})))
    return EXIT_OK


def cmd_scopes_list(ctx: Ctx, args, hub: Hub) -> int:
    ctx.emit(_as_list(hub.call("scopes.list", query={"provider": args.provider})))
    return EXIT_OK


def cmd_scopes_get(ctx: Ctx, args, hub: Hub) -> int:
    ctx.emit(_as_dict(hub.call("scopes.get", params={"scope_uid": args.scope_uid})))
    return EXIT_OK


# ── scans ────────────────────────────────────────────────────────────────────
_TERMINAL = ("done", "error")


def _scope_job(hub: Hub, scope_uid: str, job_id: str) -> Optional[dict]:
    rows = _as_list(hub.call("scope_scans.list", params={"scope_uid": scope_uid}))
    for r in rows:
        if isinstance(r, dict) and r.get("job_id") == job_id:
            return r
    if _at_cap(hub.ctx, "scope_scans.list", rows, f"scans of {scope_uid}"):
        raise CtlError(EXIT_INCOMPLETE, f"job {job_id} is not among the newest "
                                        f"{len(rows)} scans of {scope_uid} the hub lists")
    return None


def _refresh(hub: Hub, job: dict) -> dict:
    if job.get("scope_uid") and not job.get("account_id"):
        fresh = _scope_job(hub, job["scope_uid"], job["job_id"])
        if fresh is None:
            raise CtlError(EXIT_INCOMPLETE, f"job {job['job_id']} is no longer listed")
        return fresh
    return _as_dict(hub.call("scans.get", params={"job_id": job["job_id"]}))


def _wait(ctx: Ctx, hub: Hub, jobs: List[dict], timeout: float,
          interval: float) -> Tuple[List[dict], bool]:
    """Poll until every job is done or errored, or ``timeout`` passes. Returns (jobs,
    timed_out). A wait that runs out is NOT a pass (OW2-GR-010: timeout is not consent)."""
    deadline = ctx.clock() + timeout
    while True:
        if all(j.get("status") in _TERMINAL for j in jobs):
            return jobs, False
        now = ctx.clock()
        if now >= deadline:
            return jobs, True
        ctx.sleep(min(interval, deadline - now))
        jobs = [j if j.get("status") in _TERMINAL else _refresh(hub, j) for j in jobs]


def _jobs_verdict(ctx: Ctx, jobs: List[dict], timed_out: bool) -> int:
    failed = [j for j in jobs if j.get("status") == "error"]
    for j in failed:
        ctx.say(f"scan job {j.get('job_id')} failed: {j.get('error') or 'no reason given'}")
    if timed_out:
        ctx.say("the wait time ended before every scan finished. That is not a pass")
    return EXIT_INCOMPLETE if failed or timed_out else EXIT_OK


def cmd_scan_trigger(ctx: Ctx, args, hub: Hub) -> int:
    accounts = list(args.account or [])
    jobs: List[dict] = []
    not_queued: List[str] = []
    if args.scope:
        if _ACCOUNT_RE.match(args.scope):
            accounts.append(args.scope)                # an AWS scope IS its account
        else:
            jobs.append(_as_dict(hub.call("scope_scans.trigger",
                                          params={"scope_uid": args.scope})))
    if accounts or args.all:
        for acct in accounts:
            if not _ACCOUNT_RE.match(acct):
                raise CtlError(EXIT_USAGE, f"account {_printable(acct)!r} is not 12 digits")
        body = {"all": True} if args.all else {"account_ids": accounts}
        ids = _as_dict(hub.call("scans.trigger", body=body)).get("job_ids")
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            raise CtlError(EXIT_INCOMPLETE, "POST /api/scans: the answer carries no job_ids")
        aws_jobs = [_as_dict(hub.call("scans.get", params={"job_id": i})) for i in ids]
        jobs.extend(aws_jobs)
        # The hub SKIPS an id it will not scan (not active, not in this workspace, outside
        # your groups) and answers 202 regardless. Every skipped one is named here.
        queued = {j.get("account_id") for j in aws_jobs}
        not_queued = [a for a in accounts if a not in queued]
        for a in not_queued:
            ctx.say(f"account {a} was NOT queued: it is not active, not in this workspace, "
                    "or not visible to you")
        if args.all and not aws_jobs:
            ctx.say("no account was queued: the workspace has no active account you can see")
    timed_out = False
    if args.wait and jobs:
        jobs, timed_out = _wait(ctx, hub, jobs, args.wait_timeout, args.poll_interval)
    ctx.emit({"jobs": jobs, "not_queued": not_queued})
    code = _jobs_verdict(ctx, jobs, timed_out) if args.wait else \
        (EXIT_INCOMPLETE if any(j.get("status") == "error" for j in jobs) else EXIT_OK)
    if not_queued or (args.all and not any(j.get("account_id") for j in jobs)) or not jobs:
        return EXIT_INCOMPLETE
    return code


def cmd_scan_status(ctx: Ctx, args, hub: Hub) -> int:
    if args.scope and not _ACCOUNT_RE.match(args.scope):
        job = _scope_job(hub, args.scope, args.job_id)
        if job is None:
            raise CtlError(EXIT_NOT_FOUND, f"job {args.job_id} is not a scan of {args.scope}")
    else:
        job = _as_dict(hub.call("scans.get", params={"job_id": args.job_id}))
    jobs, timed_out = [job], False
    if args.wait:
        jobs, timed_out = _wait(ctx, hub, jobs, args.wait_timeout, args.poll_interval)
    ctx.emit(jobs[0])
    return _jobs_verdict(ctx, jobs, timed_out)


# ── findings export ──────────────────────────────────────────────────────────
_ISSUE_COLUMNS = ("scope_uid", "provider", "check_id", "severity", "status", "section",
                  "resource", "message", "remediation_cmd", "compliance")
_CATALOG_COLUMNS = ("scope_uid", "provider", "check_id", "severity", "status", "section",
                    "on_attack_path", "count", "distinct", "affected_shown",
                    "affected_total", "affected_truncated", "affected", "remediation_cmd",
                    "compliance")


def _affected(e: Mapping[str, Any]) -> Tuple[List[str], int, bool]:
    """(the affected resources shown, how many there are, whether the list is cut).

    The finding catalog lists at most 25 affected resources per check (the scanner's
    ``_build_finding_catalog``) and carries the true count in ``distinct``; the SAST group
    rows say it through ``capped()``'s ``affected_total`` / ``affected_truncated``. Either
    way the export states it rather than presenting 25 as all of them."""
    aff = [str(x) for x in e.get("affected") or []] if isinstance(e.get("affected"), list) \
        else []
    total = len(aff)
    for k in ("affected_total", "distinct"):
        v = e.get(k)
        if isinstance(v, int) and not isinstance(v, bool):
            total = max(total, v)
            break
    return aff, total, bool(e.get("affected_truncated")) or total > len(aff)


def _cell(v: Any) -> str:
    """A CSV cell. A value a spreadsheet would read as a formula (=, +, -, @) is prefixed
    with a quote: a resource name or a message comes from the cloud, and the cloud is
    attacker-writable."""
    if v is None:
        s = ""
    elif isinstance(v, (dict, list)):
        s = json.dumps(v, sort_keys=True, separators=(",", ":"))
    else:
        s = str(v)
    if s.startswith(_CSV_FORMULA):
        s = "'" + s
    return _CELL_CONTROL.sub("?", s)


def _csv(columns: Sequence[str], rows: Sequence[Mapping[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(columns)
    for r in rows:
        w.writerow([_cell(r.get(c)) for c in columns])
    return buf.getvalue()


def _catalog_row(e: Mapping[str, Any]) -> Dict[str, Any]:
    aff, total, cut = _affected(e)
    return {**e, "affected": ";".join(aff), "affected_shown": len(aff),
            "affected_total": total, "affected_truncated": cut}


def _fingerprint(*parts: Any) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()


def _sarif(rows: List[Dict[str, Any]], view: str, meta: Dict[str, Any]) -> Dict[str, Any]:
    rules: List[Dict[str, Any]] = []
    index: Dict[str, int] = {}
    results = []
    for r in rows:
        cid = str(r.get("check_id") or "UNKNOWN")
        sev = str(r.get("severity") or "").upper()
        if cid not in index:
            index[cid] = len(rules)
            rules.append({
                "id": cid,
                "shortDescription": {"text": cid},
                **({"fullDescription": {"text": str(r["risk"])}} if r.get("risk") else {}),
                "helpUri": TOOL_URI,
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(sev, "warning")},
                "properties": {"security-severity": _SECURITY_SEVERITY.get(sev, "5.5"),
                               "tags": ["security", str(r.get("section") or "").lower()]},
            })
        section = str(r.get("section") or "")
        uid = str(r.get("scope_uid") or "")
        if view == "issues":
            resources = [str(r.get("resource") or "")]
            text = str(r.get("message") or cid)
            props: Dict[str, Any] = {"status": r.get("status"), "scope_uid": uid}
        else:
            resources, total, cut = _affected(r)
            text = f"{cid}: {r.get('status')} on {total} resource(s)"
            props = {"status": r.get("status"), "scope_uid": uid, "affected_total": total,
                     "affected_truncated": cut}
        results.append({
            "ruleId": cid, "ruleIndex": index[cid],
            "level": _SARIF_LEVEL.get(sev, "warning"),
            "message": {"text": text},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": f"{section or 'scan'}/{cid}"},
                                     "region": {"startLine": 1, "startColumn": 1}},
                "logicalLocations": [{"name": res or section,
                                      "fullyQualifiedName": f"{uid}/{section}/{res}",
                                      "kind": "resource"} for res in (resources or [""])],
            }],
            "partialFingerprints": {"overwatch/v1": _fingerprint(uid, cid, *resources)},
            "properties": props,
        })
    notes = [{"level": "error", "message": {"text": t}} for t in meta.get("incomplete", [])]
    return {
        "$schema": SARIF_SCHEMA, "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "MonitorCloud", "informationUri": TOOL_URI,
                                "version": VERSION, "rules": rules}},
            "invocations": [{"executionSuccessful": bool(meta.get("complete")),
                             "toolExecutionNotifications": notes}],
            "results": results,
            "properties": {"overwatch": meta},
        }],
    }


#: A scope status that means the hub TRIED and the cloud refused it: "could not look",
#: which an export must never present as "nothing there".
_REFUSED_STATUSES = ("denied",)


def _org_pages(ctx: Ctx, hub: Hub):
    """(the scopes to read, the ones excluded and why, each scope's parent, the reasons
    the page set itself is incomplete).

    Excluded by design, and listed: a scope not yet onboarded (``pending``), switched off
    (``disabled``) or outside the scan's scope (``discovered``, ``excluded``, ``gone``).
    Excluded AND incomplete: a scope the cloud refused (``denied``), whose findings the hub
    cannot vouch for, and a row the hub served that is not a scope at all."""
    rows = _as_list(hub.call("scopes.list"))
    parents: Dict[str, Optional[str]] = {}
    pages, excluded, gaps = [], [], []
    bad = sum(1 for r in rows if not isinstance(r, dict))
    if bad:
        gaps.append(f"{bad} row(s) of the scope list are not scopes")
    refused = []
    for s in sorted((r for r in rows if isinstance(r, dict)),
                    key=lambda r: str(r.get("scope_uid"))):
        uid = str(s.get("scope_uid") or "")
        parents[uid] = s.get("parent_uid")
        if not _ID_RE.match(uid):
            excluded.append({"scope_uid": _printable(uid), "reason": "unreadable scope uid"})
            gaps.append("a scope uid the CLI cannot address")
        elif s.get("status") != "active":
            excluded.append({"scope_uid": uid, "reason": f"status {s.get('status')}"})
            if s.get("status") in _REFUSED_STATUSES:
                refused.append(uid)
        elif (s.get("lifecycle") or "in_scope") != "in_scope":
            excluded.append({"scope_uid": uid, "reason": f"lifecycle {s.get('lifecycle')}"})
        else:
            pages.append(s)
    if refused:
        gaps.append(f"{len(refused)} scope(s) the cloud refused the hub's role on (status "
                    "denied), so their findings cannot be confirmed: " + ", ".join(refused))
    if excluded:
        ctx.notice(f"{len(excluded)} scope(s) not exported: "
                   + ", ".join(f"{e['scope_uid']} ({e['reason']})" for e in excluded))
    return pages, excluded, parents, gaps


def _findings_page(hub: Hub, key: str, uid: str) -> Dict[str, Any]:
    body = _as_dict(hub.call(key, params={"scope_uid": uid}))
    if not isinstance(body.get("findings"), list) or not isinstance(body.get("scanned"), bool):
        raise CtlError(EXIT_INCOMPLETE, f"{uid}: the answer is not a findings page")
    return body


def cmd_findings_export(ctx: Ctx, args, hub: Hub) -> int:
    view = args.view
    key = "findings.issues" if view == "issues" else "findings.catalog"
    excluded: List[dict] = []
    parents: Dict[str, Optional[str]] = {}
    incomplete: List[str] = []
    if args.org:
        pages, excluded, parents, page_gaps = _org_pages(ctx, hub)
        incomplete.extend(page_gaps)
        source = {"kind": "org"}
    else:
        uid = args.account or args.scope
        if args.account and not _ACCOUNT_RE.match(args.account):
            raise CtlError(EXIT_USAGE, "--account takes a 12-digit account id")
        pages = [{"scope_uid": uid}]
        source = {"kind": "scope", "scope_uid": uid}
    # --fail-on is judged on every RESULT (the issues route), whichever view is exported. A
    # catalog entry's status is the status of the FIRST result for its check, so a check
    # that emits a WARN and then a FAIL reads WARN there, and a gate on it would pass.
    gate_on_issues = view == "catalog" and bool(args.fail_on)
    rows: List[Dict[str, Any]] = []
    gate_rows: List[Dict[str, Any]] = []
    scanned, unscanned, failed = [], [], []
    malformed = 0
    for page in pages:
        uid = str(page["scope_uid"])
        try:
            body = _findings_page(hub, key, uid)
            gate_body = _findings_page(hub, "findings.issues", uid) if gate_on_issues else body
        except CtlError as e:
            if not args.org or e.code == EXIT_AUTH:
                raise                                  # one scope: its own answer and code
            failed.append({"scope_uid": uid, "error": ctx.scrub(e.message)})
            ctx.say(f"page {uid} failed: {e.message}")
            continue
        if not body["scanned"]:
            unscanned.append(uid)
            continue
        scanned.append(uid)
        provider = body.get("provider")
        for it in body["findings"]:
            if not isinstance(it, dict):
                malformed += 1
                continue
            if view == "issues" and it.get("status") in ("PASS", "INFO"):
                continue                               # the route serves every result
            rows.append({"scope_uid": uid, "provider": provider, **it})
        if gate_on_issues:
            gate_rows.extend(it for it in gate_body["findings"] if isinstance(it, dict))

    # A scope with no scan of its own may be covered by an ancestor's scan (a GCP project
    # inside a scanned organisation). Only one no ancestor covers is a gap.
    covered, not_scanned = {}, []
    for uid in unscanned:
        p, seen = parents.get(uid), 0
        while p and seen <= len(parents):
            if p in scanned:
                covered[uid] = p
                break
            p, seen = parents.get(p), seen + 1
        else:
            not_scanned.append(uid)
    if malformed:
        incomplete.append(f"{malformed} row(s) the hub served are not finding objects and "
                          "are not in this export")
    if failed:
        incomplete.append(f"{len(failed)} of {len(pages)} page(s) failed: "
                          + ", ".join(f["scope_uid"] for f in failed))
    if not_scanned:
        incomplete.append(f"{len(not_scanned)} scope(s) have never been scanned, so an "
                          "empty result there is not a clean one: " + ", ".join(not_scanned))
    if args.org and not pages:
        incomplete.append("the workspace has no active, in-scope scope to export")
    capped_entries = 0
    if view == "catalog":
        capped_entries = sum(1 for r in rows if _affected(r)[2])
    floor = _SEV_RANK.get(args.fail_on or "", 0)
    blocking = sum(1 for r in (gate_rows if gate_on_issues else rows)
                   if args.fail_on and r.get("status") == "FAIL"
                   and _SEV_RANK.get(str(r.get("severity") or "").upper(), 0) >= floor)
    meta = {
        "tool": {"name": PROG, "version": VERSION},
        "hub": hub.s.origin, "workspace": hub.s.workspace,
        "generated_at": _iso(ctx.clock()),
        "source": {**source, "view": view, "route": f"GET {API_PREFIX}{ROUTES[key].path}"},
        "count": len(rows),
        "complete": not incomplete,
        "incomplete": incomplete,
        "coverage": {"scopes_requested": len(pages), "scopes_read": len(scanned),
                     "not_scanned": not_scanned, "covered_by_ancestor_scan": covered,
                     "excluded": excluded, "failed": failed},
        "visibility": VISIBILITY_RESTRICTED if ctx.restricted else "unrestricted",
        "fail_on": args.fail_on, "blocking": blocking,
        "blocking_judged_on": ("every FAIL result (GET /api/scopes/{scope_uid}/findings)"
                               if args.fail_on else None),
    }
    if view == "catalog":
        meta["truncation"] = {
            "entries_with_capped_affected_list": capped_entries,
            "note": "the finding catalog lists at most a capped number of affected resources "
                    "per check; affected_total carries the true count. --view issues has "
                    "one row per resource and no cap.",
        }
        meta["status_note"] = ("a catalog entry's status is the status of the first result "
                               "for its check. A check with a WARN and a FAIL can show WARN "
                               "here. --fail-on is judged on every result.")
    if capped_entries:
        ctx.notice(f"{capped_entries} catalog entr{'y lists' if capped_entries == 1 else 'ies list'}"
                   " fewer affected resources than it has (declared per row as "
                   "affected_truncated; --view issues has every resource)")
    for line in incomplete:
        ctx.say("INCOMPLETE: " + line)

    if args.format == "json":
        text = json.dumps({**meta, "findings": rows}, indent=2, ensure_ascii=args.output == "-")
    elif args.format == "sarif":
        text = json.dumps(_sarif(rows, view, meta), indent=2, ensure_ascii=args.output == "-")
    else:
        text = _csv(_ISSUE_COLUMNS if view == "issues" else _CATALOG_COLUMNS,
                    rows if view == "issues" else [_catalog_row(r) for r in rows])
    transport_gap = bool(failed)
    if transport_gap and not args.partial_ok:
        ctx.say(f"nothing was written to {args.output}. The export is missing pages, and a "
                "file that lacks them without any warning looks complete (pass --partial-ok "
                "to write it with the gap declared)")
    else:
        _write_output(ctx, args.output, text)
        dest = "stdout" if args.output == "-" else args.output
        ctx.say(f"exported {len(rows)} finding(s) from {len(scanned)} scope(s) "
                f"({view} view, {args.format}) to {dest}"
                + ("; INCOMPLETE" if incomplete else ""))
    if blocking:
        ctx.say(f"{blocking} FAIL finding(s) at or above {args.fail_on}")
        return EXIT_FINDINGS
    return EXIT_INCOMPLETE if incomplete else EXIT_OK


# ── SBOM ─────────────────────────────────────────────────────────────────────
def cmd_sbom_subjects(ctx: Ctx, args, hub: Hub) -> int:
    ctx.emit(_as_list(hub.call("sbom.subjects", params={"account_id": args.account})))
    return EXIT_OK


def cmd_sbom_snapshots(ctx: Ctx, args, hub: Hub) -> int:
    rows = _as_list(hub.call("sbom.snapshots", params={"account_id": args.account},
                             query={"subject": args.subject}))
    cut = _at_cap(ctx, "sbom.snapshots", rows, "SBOM snapshots")
    ctx.emit(rows)
    return EXIT_INCOMPLETE if cut else EXIT_OK


def cmd_sbom_diff(ctx: Ctx, args, hub: Hub) -> int:
    ctx.emit(_as_dict(hub.call("sbom.diff", params={"account_id": args.account},
                               query={"subject": args.subject, "from": args.from_id,
                                      "to": args.to_id})))
    return EXIT_OK


_SPDX_ID = re.compile(r"^[A-Za-z0-9.+\-]+$")


def _cyclonedx(rows: List[Dict[str, Any]], meta: Dict[str, Any]) -> Dict[str, Any]:
    comps = []
    for r in rows:
        lic = r.get("license_spdx")
        licenses = ([{"license": {"id": lic}}] if lic and _SPDX_ID.match(str(lic)) else
                    [{"expression": str(lic)}] if lic else
                    [{"license": {"name": str(r["license_raw"])}}] if r.get("license_raw")
                    else [])
        comps.append({
            "type": "library",
            "bom-ref": f"{r.get('snapshot_id')}:{r.get('purl_identity')}",
            "name": str(r.get("name") or r.get("purl_identity") or ""),
            **({"version": str(r["version"])} if r.get("version") else {}),
            **({"purl": str(r["purl"])} if r.get("purl") else {}),
            **({"licenses": licenses} if licenses else {}),
            "properties": [{"name": "overwatch:snapshot_id", "value": str(r.get("snapshot_id"))},
                           {"name": "overwatch:license_category",
                            "value": str(r.get("license_category") or "")}],
        })
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {
            "timestamp": meta["generated_at"],
            "tools": {"components": [{"type": "application", "name": PROG,
                                      "version": VERSION}]},
            "properties": [{"name": "overwatch:account", "value": meta["account"]},
                           {"name": "overwatch:complete",
                            "value": "true" if meta["complete"] else "false"},
                           {"name": "overwatch:count", "value": str(meta["count"])}],
        },
        "components": comps,
    }


def cmd_sbom_export(ctx: Ctx, args, hub: Hub) -> int:
    rows = _as_list(hub.call("sbom.components", params={"account_id": args.account},
                             query={"snapshot": args.snapshot,
                                    "license": args.license_category}))
    rows = [r for r in rows if isinstance(r, dict)]
    cut = _at_cap(ctx, "sbom.components", rows, "SBOM components")
    meta = {"tool": {"name": PROG, "version": VERSION}, "hub": hub.s.origin,
            "workspace": hub.s.workspace, "generated_at": _iso(ctx.clock()),
            "account": args.account, "snapshot": args.snapshot or "latest of every subject",
            "count": len(rows), "complete": not cut,
            "incomplete": ([f"the hub returned {len(rows)} components, its undeclared limit "
                            "for this route; more may exist"] if cut else []),
            "visibility": VISIBILITY_RESTRICTED if ctx.restricted else "unrestricted"}
    if args.format == "json":
        text = json.dumps({**meta, "components": rows}, indent=2, ensure_ascii=args.output == "-")
    elif args.format == "cyclonedx":
        text = json.dumps(_cyclonedx(rows, meta), indent=2, ensure_ascii=args.output == "-")
    else:
        text = _csv(("snapshot_id", "name", "version", "ecosystem", "purl", "purl_identity",
                     "license_spdx", "license_raw", "license_category", "origin"), rows)
    if cut and not args.partial_ok:
        ctx.say(f"nothing was written to {args.output}: the component list may be truncated "
                "(pass --partial-ok to write it with the gap declared)")
    else:
        _write_output(ctx, args.output, text)
        dest = "stdout" if args.output == "-" else args.output
        ctx.say(f"exported {len(rows)} component(s) to {dest}"
                + ("; POSSIBLY TRUNCATED" if cut else ""))
    return EXIT_INCOMPLETE if cut else EXIT_OK


# ── policies and rules ───────────────────────────────────────────────────────
def _find(rows: List[Any], ident: str, what: str) -> dict:
    for r in rows:
        if isinstance(r, dict) and str(r.get("id")) == ident:
            return r
    raise CtlError(EXIT_NOT_FOUND, f"no {what} {ident!r} is visible to you")


def cmd_policies_list(ctx: Ctx, args, hub: Hub) -> int:
    ctx.emit(_as_list(hub.call("policies.list")))
    return EXIT_OK


def cmd_policies_get(ctx: Ctx, args, hub: Hub) -> int:
    ctx.emit(_find(_as_list(hub.call("policies.list")), args.id, "policy"))
    return EXIT_OK


def cmd_rules_list(ctx: Ctx, args, hub: Hub) -> int:
    ctx.emit(_as_list(hub.call(RULE_KINDS[args.kind].list)))
    return EXIT_OK


def cmd_rules_get(ctx: Ctx, args, hub: Hub) -> int:
    k = RULE_KINDS[args.kind]
    if k.get is None:
        ctx.emit(_find(_as_list(hub.call(k.list)), args.id, args.kind[:-1]))
    else:
        ctx.emit(_as_dict(hub.call(k.get, params={k.id_param: args.id})))
    return EXIT_OK


def cmd_rules_apply(ctx: Ctx, args, hub: Hub) -> int:
    """Create (no ``id``) or update (``id``) each object in the file through the hub's own
    admin routes. The hub's RBAC decides; the CLI adds nothing. An update of an id the hub
    does not hold is a 404, never a silent create."""
    k = RULE_KINDS[args.kind]
    doc = _read_json_file(ctx, args.file, "rules file")
    objs = doc if isinstance(doc, list) else [doc]
    if not objs or not all(isinstance(o, dict) for o in objs):
        raise CtlError(EXIT_USAGE, "the rules file must hold a JSON object or a list of them")
    plan = []
    for o in objs:
        ident = o.get("id")
        body = {key: v for key, v in o.items() if key not in _SERVER_FIELDS}
        if ident is None:
            plan.append(("create", k.create, None, body))
        else:
            ident = str(ident)
            if not _ID_RE.match(ident) or ident in (".", ".."):
                raise CtlError(EXIT_USAGE, f"id {_printable(ident)!r} is not a valid id")
            plan.append(("update", k.update, ident, body))
    if args.dry_run:
        ctx.emit([{"action": a, "route": f"{ROUTES[r].method} {API_PREFIX}{ROUTES[r].path}",
                   "id": i, "body": b} for a, r, i, b in plan])
        return EXIT_OK
    done = []
    for n, (action, route, ident, body) in enumerate(plan):
        try:
            a = hub.call(route, params={k.id_param: ident} if ident else None, body=body)
        except CtlError as e:
            ctx.emit(done)
            # With nothing applied the refusal keeps its own code (4, 3, 5...). Once some
            # objects are live the hub holds HALF the file: that is an incomplete apply, not
            # a request refused before anything happened, and it is exit 2.
            raise CtlError(e.code if n == 0 else EXIT_INCOMPLETE,
                           f"{e.message} (applied {n} of {len(plan)} before this one; "
                           "nothing after it was sent; the ids created are on stdout)") \
                from None
        obj = a.data if isinstance(a.data, dict) else {}
        done.append({"action": action, "id": obj.get("id", ident), "object": obj})
    ctx.emit(done)
    return EXIT_OK


# ── ingest and gate ──────────────────────────────────────────────────────────
def cmd_ingest(ctx: Ctx, args, hub: Hub) -> int:
    doc = _read_json_file(ctx, args.file, "document")
    if not isinstance(doc, dict):
        raise CtlError(EXIT_USAGE, "the document must be a JSON object (SARIF, CycloneDX, "
                                   "SPDX or OpenVEX/CSAF)")
    body = {"doc": doc, "source_tool": args.source_tool,
            "target_resource": args.target_resource}
    out = _as_dict(hub.call("ingest", params={"account_id": args.account}, body=body))
    ctx.emit(out)
    if out.get("complete") is False:
        ctx.say("the hub recorded this upload as INCOMPLETE: "
                + "; ".join(str(g) for g in out.get("coverage_gaps") or []))
        return EXIT_INCOMPLETE
    return EXIT_OK


def cmd_gate(ctx: Ctx, args, hub: Hub) -> int:
    doc = _read_json_file(ctx, args.file, "document")
    if not isinstance(doc, dict):
        raise CtlError(EXIT_USAGE, "the document must be a JSON object (an image SBOM)")
    body: Dict[str, Any] = {"doc": doc, "source_tool": args.source_tool,
                            "target_resource": args.target_resource,
                            "environment": args.environment}
    if args.policy_file:
        body["policy"] = _read_json_file(ctx, args.policy_file, "policy file")
    if args.break_glass_file:
        body["break_glass"] = _read_json_file(ctx, args.break_glass_file, "break-glass file")
    out = _as_dict(hub.call("gate", params={"account_id": args.account}, body=body))
    ctx.emit(out)
    code = out.get("exit_code")
    if type(code) is not int or code not in (EXIT_OK, EXIT_FINDINGS, EXIT_INCOMPLETE):
        ctx.say("the hub's gate answer carries no verdict exit code; that is not a pass")
        return EXIT_INCOMPLETE
    ctx.say({EXIT_OK: "gate: pass", EXIT_FINDINGS: "gate: BLOCKED",
             EXIT_INCOMPLETE: "gate: could not be verified (not a pass)"}[code])
    return code


# ═══════════════════════════════════════════════════════════════════════════════
#  The command line
# ═══════════════════════════════════════════════════════════════════════════════
#: An argparse message that quotes the rejected value ('...' or "...", repr-escaped).
_ARGPARSE_VALUE = re.compile(
    r"(invalid choice|invalid [\w ]+ value|ignored explicit argument):? "
    r"(?:'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")")


def _seconds(text: str) -> float:
    """A positive, finite number of seconds: 0 would poll in a tight loop, a negative one
    would fail after the scans were queued, and nan would never time out."""
    v = float(text)
    if not math.isfinite(v) or v <= 0:
        raise ValueError(text)
    return v


_seconds.__name__ = "seconds"          # argparse names the type in its message


def build_parser(out=None, err=None) -> argparse.ArgumentParser:
    out_stream, err_stream = out, err

    class _Parser(argparse.ArgumentParser):
        """argparse with exit 4 for a usage error (its own default, 2, is D5's
        INCOMPLETE here) and the streams main() was given."""
        def _print_message(self, message, file=None):
            if message:
                target = out_stream if file is sys.stdout else err_stream
                (target or file or sys.stderr).write(message)

        def exit(self, status=0, message=None):
            if message:
                self._print_message(message, sys.stderr)
            raise SystemExit(status)

        def error(self, message):
            # argparse echoes the values it rejects, so a credential typed on the command
            # line (`--token VALUE`, `--password-stdin=VALUE`, a token where a number goes)
            # would land in a CI log. Flags are named; values never are.
            head = "unrecognized arguments:"
            if message.startswith(head):
                flags = [t.split("=", 1)[0] for t in message[len(head):].split()
                         if t.startswith("-")]
                message = (f"{head} {' '.join(flags) or '(positional values)'} (values are "
                           "not shown. Never put a credential on the command line)")
            message = _ARGPARSE_VALUE.sub(r"\1 (value not shown)", message)
            self.print_usage(sys.stderr)
            self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")

    S = argparse.SUPPRESS
    # allow_abbrev=False everywhere: with it on, `--token SECRET` is read as an abbreviation
    # of --token-file, and the secret becomes a file name an error message prints.
    common = _Parser(add_help=False, allow_abbrev=False)
    g = common.add_argument_group("hub connection (flag > environment > config file)")
    g.add_argument("--hub-url", default=S, help="the hub console's https URL (OW_HUB_URL); "
                                                "there is no default host")
    g.add_argument("--workspace", default=S, help="X-Workspace-Id (OW_WORKSPACE)")
    g.add_argument("--token-file", default=S,
                   help="a 0600 file holding the token your identity proxy accepts "
                        "(else OW_TOKEN, OW_TOKEN_FILE); never on the command line")
    g.add_argument("--auth-header", default=S, help="header the token goes in "
                                                    "(default Authorization)")
    g.add_argument("--auth-scheme", default=S, help="scheme before the token (default "
                                                    "Bearer; empty to send the token alone)")
    g.add_argument("--session-file", default=S,
                   help="the session `login` wrote (default in ~/.config/overwatch)")
    g.add_argument("--client-cert", default=S, help="client certificate for an mTLS proxy")
    g.add_argument("--client-key", default=S, help="its key (a 0600 file)")
    g.add_argument("--ca-file", default=S, help="PEM bundle for a hub behind a private CA "
                                                "(OW_HUB_CA_FILE); verification is never off")
    g.add_argument("--config", default=S, help="JSON config file (OW_CONFIG; default "
                                               "~/.config/overwatch/overwatchctl.json)")
    g.add_argument("--timeout", type=float, default=S, help=f"seconds per socket operation "
                                                            f"(default {DEFAULT_TIMEOUT:g})")
    g.add_argument("--max-time", type=float, default=S, help=f"seconds per request "
                                                             f"(default {DEFAULT_MAX_TIME:g})")
    g.add_argument("--max-response-mb", type=int, default=S,
                   help=f"largest answer accepted (default {DEFAULT_MAX_RESPONSE_MB})")

    exits = "\n".join(f"  {c}  {d}" for c, d in sorted(EXIT_CODES.items()))
    root = _Parser(prog=PROG, parents=[common], allow_abbrev=False,
                   formatter_class=argparse.RawDescriptionHelpFormatter,
                   description="overwatchctl — the MonitorCloud platform CLI over your hub's API",
                   epilog="exit codes:\n" + exits)
    root.add_argument("--version", action="version", version=f"{PROG} {VERSION}")
    verbs = root.add_subparsers(dest="verb", metavar="VERB")

    def leaf(parent, name, func, helptext):
        p = parent.add_parser(name, parents=[common], help=helptext, description=helptext,
                              allow_abbrev=False)
        p.set_defaults(func=func)
        return p

    def group(name, helptext):
        p = verbs.add_parser(name, help=helptext, description=helptext,
                             allow_abbrev=False)
        sub = p.add_subparsers(dest="sub", metavar="SUBVERB")
        p.set_defaults(group=p)
        return sub

    leaf(verbs, "whoami", cmd_whoami, "what the hub sees: workspace and visibility")
    p = leaf(verbs, "login", cmd_login, "local sign-in: keep a session for this hub")
    p.add_argument("--username")
    p.add_argument("--password-stdin", action="store_true",
                   help="read the password (and an authenticator code on line 2) from stdin")
    leaf(verbs, "logout", cmd_logout, "end the local sign-in session and delete it")

    sub = group("accounts", "AWS accounts")
    p = leaf(sub, "list", cmd_accounts_list, "list accounts")
    p.add_argument("--status", help="onboarding status (pending/active/denied/disabled)")
    p.add_argument("--health")
    p = leaf(sub, "get", cmd_accounts_get, "one account")
    p.add_argument("account_id")

    sub = group("scopes", "every cloud's scopes (AWS accounts projected)")
    p = leaf(sub, "list", cmd_scopes_list, "list scopes")
    p.add_argument("--provider")
    p = leaf(sub, "get", cmd_scopes_get, "one scope")
    p.add_argument("scope_uid")

    def wait_opts(p):
        p.add_argument("--wait", action="store_true", help="poll until the scan finishes")
        p.add_argument("--wait-timeout", type=_seconds, default=DEFAULT_WAIT_TIMEOUT)
        p.add_argument("--poll-interval", type=_seconds, default=DEFAULT_POLL_INTERVAL)

    sub = group("scan", "queue a scan, follow it")
    p = leaf(sub, "trigger", cmd_scan_trigger, "queue scans (analyst; a scope scan is admin)")
    m = p.add_mutually_exclusive_group(required=True)
    m.add_argument("--account", action="append", help="12-digit account (repeatable)")
    m.add_argument("--all", action="store_true", help="every active account you can see")
    m.add_argument("--scope", help="a scope uid (an AWS account, or another cloud's scope)")
    wait_opts(p)
    p = leaf(sub, "status", cmd_scan_status, "a scan job's status")
    p.add_argument("job_id")
    p.add_argument("--scope", help="the scope a non-AWS scan job belongs to")
    wait_opts(p)

    sub = group("findings", "findings")
    p = leaf(sub, "export", cmd_findings_export, "export every finding the hub serves")
    m = p.add_mutually_exclusive_group(required=True)
    m.add_argument("--account")
    m.add_argument("--scope")
    m.add_argument("--org", action="store_true", help="every active, in-scope scope")
    p.add_argument("--view", choices=("issues", "catalog"), default="issues",
                   help="issues: one row per FAIL/WARN resource (default); catalog: one row "
                        "per check with its write-up")
    p.add_argument("--format", choices=("json", "csv", "sarif"), default="json")
    p.add_argument("-o", "--output", default="-", help="file (default stdout)")
    p.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 on a FAIL at or above")
    p.add_argument("--partial-ok", action="store_true",
                   help="write the file even when pages failed (the gap is declared in it; "
                        "the exit is still 2)")

    sub = group("sbom", "supply chain: SBOM snapshots, diffs and components")
    p = leaf(sub, "subjects", cmd_sbom_subjects, "diffable subjects")
    p.add_argument("--account", required=True)
    p = leaf(sub, "snapshots", cmd_sbom_snapshots, "snapshots, newest first")
    p.add_argument("--account", required=True)
    p.add_argument("--subject")
    p = leaf(sub, "diff", cmd_sbom_diff, "diff two snapshots of one subject")
    p.add_argument("--account", required=True)
    p.add_argument("--subject")
    p.add_argument("--from", dest="from_id")
    p.add_argument("--to", dest="to_id")
    p = leaf(sub, "export", cmd_sbom_export, "export components")
    p.add_argument("--account", required=True)
    p.add_argument("--snapshot", help="one snapshot (default: the latest of every subject)")
    p.add_argument("--license-category")
    p.add_argument("--format", choices=("json", "csv", "cyclonedx"), default="json")
    p.add_argument("-o", "--output", default="-")
    p.add_argument("--partial-ok", action="store_true")

    sub = group("policies", "policy-as-code rules (configured on the hub; read-only here)")
    leaf(sub, "list", cmd_policies_list, "list policies with their roll-up")
    p = leaf(sub, "get", cmd_policies_get, "one policy")
    p.add_argument("id")

    sub = group("rules", "authored controls, correlation rules, workflow rules, frameworks")
    kinds = tuple(RULE_KINDS)
    p = leaf(sub, "list", cmd_rules_list, "list one kind")
    p.add_argument("--kind", choices=kinds, required=True)
    p = leaf(sub, "get", cmd_rules_get, "one object")
    p.add_argument("--kind", choices=kinds, required=True)
    p.add_argument("id")
    p = leaf(sub, "apply", cmd_rules_apply, "create (no id) or update (id) from a JSON file "
                                            "(the hub's admin role decides)")
    p.add_argument("--kind", choices=kinds, required=True)
    p.add_argument("-f", "--file", required=True, help="JSON object or list ('-' = stdin)")
    p.add_argument("--dry-run", action="store_true", help="print what would be sent")

    p = leaf(verbs, "ingest", cmd_ingest, "upload a SARIF / CycloneDX / SPDX / VEX document "
                                          "(ingest role)")
    p.add_argument("--account", required=True)
    p.add_argument("file", help="the document ('-' = stdin)")
    p.add_argument("--source-tool")
    p.add_argument("--target-resource")
    p = leaf(verbs, "gate", cmd_gate, "image-assurance gate: upload an image SBOM and exit "
                                      "on the hub's verdict")
    p.add_argument("--account", required=True)
    p.add_argument("file")
    p.add_argument("--source-tool")
    p.add_argument("--target-resource")
    p.add_argument("--environment", default="production")
    p.add_argument("--policy-file")
    p.add_argument("--break-glass-file", help="an attributed, expiring override (JSON)")
    return root


_NO_HUB_VERBS = (cmd_login,)


class _Scrubbed:
    """A stream that passes every write through the context's scrubber: argparse's own
    usage and error text goes out this way too."""

    def __init__(self, stream, ctx: Ctx):
        self.stream, self.ctx = stream, ctx

    def write(self, text: str) -> int:
        return self.stream.write(self.ctx.scrub(text))

    def flush(self) -> None:
        if hasattr(self.stream, "flush"):
            self.stream.flush()


def main(argv: Optional[Sequence[str]] = None, *, environ: Optional[Mapping[str, str]] = None,
         transport: Optional[Callable[..., Response]] = None, stdin=None, stdout=None,
         stderr=None, sleep: Optional[Callable[[float], None]] = None,
         clock: Optional[Callable[[], float]] = None,
         getpass: Optional[Callable[[str], str]] = None) -> int:
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    ctx = Ctx(env=dict(os.environ if environ is None else environ), out=out, err=err,
              stdin=stdin or sys.stdin, transport=transport or _default_request,
              sleep=sleep or time.sleep, clock=clock or time.time,
              getpass=getpass or (lambda prompt: _getpass.getpass(prompt, stream=err)))
    for name in ("OW_TOKEN", "OW_SESSION"):           # known before argparse can echo them
        ctx.secret((ctx.env.get(name) or "").strip())
    parser = build_parser(_Scrubbed(out, ctx), _Scrubbed(err, ctx))
    try:
        args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else EXIT_USAGE
    func = getattr(args, "func", None)
    if func is None:
        (getattr(args, "group", None) or parser).print_help(err)
        return EXIT_USAGE
    try:
        if func in _NO_HUB_VERBS:
            return func(ctx, args)
        hub = Hub(ctx, resolve_settings(ctx, args))
        return func(ctx, args, hub)
    except CtlError as e:
        ctx.say(f"error: {e.message}")
        return e.code
    except Exception as e:                             # noqa: BLE001 - never a raw traceback
        ctx.say(f"error: {type(e).__name__}: {e}")
        return EXIT_INCOMPLETE


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
