#!/usr/bin/env python3
"""cnapp_scm.py — the SCM integration on the hub (AccuKnox parity P1.5 / P1.6).

GitHub Apps, GitLab and Bitbucket Cloud: a webhook says a commit is ready, the hub asks
the customer's OWN pipeline (one that runs the P1.2 overwatch-scan wrapper) to scan it,
the runner posts its documents and a completion record, and the hub decides an
``aws_guardrail`` verdict and decorates the pull request with a status, one summary
comment updated in place, and (GitHub) line annotations. The decisions are
``engine/cnapp_scm.py``'s; this module keeps the ledgers and talks to the provider.

THE HUB NEVER CLONES CODE. Nothing here reads repository contents: not a file, not a
tree, not an archive. The one repository read is a pull request's changed-file list
(GitHub ``pulls/{n}/files``), used only to place annotations on changed lines.

TENANCY. A connection (one GitHub App, or one set of GitLab / Bitbucket credentials)
belongs to ONE workspace, and a binding belongs to its connection's workspace. A webhook
names its connection in the URL (``?connection=``); the hub verifies it with THAT
connection's secret before parsing anything, then looks for a binding only among that
connection's own. A repository is bound at most once across the whole hub
(``ux_scmbind_repo``), and a GitHub App can be registered by one workspace only, after it
proves it holds the App's private key (``GET /app`` with a JWT signed by it). An unbound
repository is acknowledged and ignored, never auto-created.

EGRESS. Every call goes through the connector seam (``cnapp_connectors.default_http_post``):
HTTPS only, the SSRF guard on every host (``CNAPP_CONNECTOR_PRIVATE_HOSTS`` opts an
internal GitHub Enterprise Server or GitLab self-managed host in), no cross-host
redirect. The hosts are the three providers' cloud APIs, used only once a workspace
creates a connection for that provider, or the operator's own server named on the
connection. NETWORK.md lists them.

SECRETS. The App private key, the webhook secrets, the GitLab and Bitbucket tokens and
the GitLab trigger tokens are written through the secret writer and kept ONLY as
``secretsmanager://`` refs; they are read transiently for one request, scrubbed from every
error the hub records, and never returned by the API.

PERMISSIONS (state them exactly, and ask for no more):

GitHub App (repository permissions): Actions read and write (``workflow_dispatch``),
Checks read and write (check runs and annotations), Pull requests read and write (the
summary comment and the changed-file list), Metadata read (mandatory). Events: Pull
request. Branch (push) scans additionally need Contents READ, solely because GitHub
delivers ``push`` events only to an App holding it; the hub calls no contents endpoint and
asks for no contents permission on any token it mints. ``repository_dispatch`` instead of
``workflow_dispatch`` needs Contents WRITE: supported, discouraged, flagged by the binding
test. Every installation token is minted for ONE repository and only the permissions the
operation needs.

GitLab: a project (or group) access token with the ``api`` scope and the Developer role,
for the commit status and the merge-request note (GitLab has no narrower scope that can
write either), plus a pipeline trigger token for the project. Webhooks: Push events and
Merge request events, with a signing token (preferred) or a secret token.

Bitbucket Cloud: a repository (or workspace) access token with ``pipeline:write`` (run a
pipeline), ``repository`` (build status) and ``pullrequest`` (comments), per Atlassian's
REST reference for those three operations. Webhooks: Repository push, Pull request
created and updated, with a secret.
"""
from __future__ import annotations

import base64
import json
import re
import secrets as _secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from engine import aws_guardrail as G
from engine import aws_ingest
from engine import cnapp_scm as S
from hub import cnapp_connectors as cc

GITHUB_API = "https://api.github.com"
GITLAB_URL = "https://gitlab.com"
BITBUCKET_API = "https://api.bitbucket.org"
DEFAULT_API = {"github": GITHUB_API, "gitlab": GITLAB_URL, "bitbucket": BITBUCKET_API}

USER_AGENT = "overwatch-hub-scm"
GITHUB_API_VERSION = "2022-11-28"
CHECK_NAME = "MonitorCloud"
STATUS_KEY = "OVERWATCH"
HTTP_TIMEOUT = 10.0

#: Webhook intake per connection per minute, before verification. Bounds the secret-store
#: reads an unauthenticated caller can cause by naming a connection id.
WEBHOOK_RATE_PER_MINUTE = 300
SECRET_CACHE_SECONDS = 60
#: Open runs one sweep closes; the rest wait for the next tick (every few minutes).
SWEEP_BATCH = 500
MAX_PR_FILE_PAGES = 30               # GitHub returns at most 3000 files (30 pages of 100)

#: What each operation's installation token may do. Nothing else is ever requested.
GITHUB_DISPATCH_PERMS = {"workflow_dispatch": {"actions": "write"},
                         "repository_dispatch": {"contents": "write"}}
GITHUB_DECORATE_PERMS = {"checks": "write", "pull_requests": "write"}
GITHUB_REQUIRED = {"actions": "write", "checks": "write", "pull_requests": "write",
                   "metadata": "read"}

_CONN_ID = re.compile(r"^scmc-[0-9a-f]{16}$")
_BIND_ID = re.compile(r"^scmb-[0-9a-f]{16}$")
RUN_ID_RE = re.compile(r"^scmr-[0-9a-f]{32}$")
_ACCOUNT = re.compile(r"^[0-9]{12}$")
_REPO = {"github": re.compile(r"^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$"),
         "gitlab": re.compile(r"^[A-Za-z0-9_.-]{1,255}(?:/[A-Za-z0-9_.-]{1,255}){1,9}$"),
         "bitbucket": re.compile(r"^[A-Za-z0-9_.-]{1,62}/[A-Za-z0-9_.-]{1,62}$")}
_STABLE = {"github": re.compile(r"^[0-9]{1,20}$"), "gitlab": re.compile(r"^[0-9]{1,20}$"),
           "bitbucket": re.compile(r"^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$")}
_STABLE_HINT = {"github": "the App installation id (digits)",
                "gitlab": "the project id (digits)",
                "bitbucket": "the repository UUID, with its braces"}


class ScmError(ValueError):
    """A request the hub refuses (→ 400)."""


class ScmNotFound(KeyError):
    """Unknown, or another workspace's (→ 404; existence is never disclosed)."""


class ScmConflict(Exception):
    """A collision or a closed run (→ 409). Never names another workspace."""


class ScmRateLimited(Exception):
    """Too many webhook requests for one connection (→ 429)."""


class ScmUnavailable(Exception):
    """The hub could not read what it needs to verify (→ 503; the provider retries)."""


class ScmHeld(Exception):
    """The connection's workspace is suspended or archived, so no pipeline is started
    (→ 423; review 2026-11-22, A-3). Raised only after the delivery proved itself."""


# ═══════════════════════════════════════════════════════════════════════════════
#  The store
# ═══════════════════════════════════════════════════════════════════════════════
CONN_COLS = ["connection_id", "workspace_id", "provider", "name", "api_url", "host",
             "app_id", "webhook_mode", "credential_ref", "webhook_secret_ref", "created_by",
             "created_at", "updated_at"]
BIND_COLS = ["binding_id", "connection_id", "workspace_id", "provider", "host", "repo",
             "repo_key", "installation_id", "account_id", "config_json", "trigger_ref",
             "enabled", "created_by", "created_at", "updated_at"]
DELIVERY_COLS = ["connection_id", "workspace_id", "provider", "delivery_id", "body_sha256",
                 "event", "repo", "binding_id", "account_id", "run_id", "outcome", "detail",
                 "received_at"]
RUN_COLS = ["run_id", "binding_id", "workspace_id", "account_id", "provider", "repo", "event",
            "ref", "base_branch", "head_sha", "pr_number", "mode", "fail_on", "status",
            "dispatch_detail", "summary_json", "verdict_json", "check_ref", "comment_ref",
            "decoration_status", "decoration_detail", "created_at", "updated_at",
            "completed_at"]


def _row(r) -> Optional[dict]:
    return dict(r) if r is not None else None


class ScmStore:
    """The five v42 tables. Every list is filtered by workspace in SQL."""

    def __init__(self, be):
        self._be = be

    # ── connections ──
    def insert_connection(self, row: dict) -> None:
        ph = ",".join("?" * len(CONN_COLS))
        self._be.execute(f"INSERT INTO scm_connections({','.join(CONN_COLS)}) VALUES({ph})",
                         [row.get(c) for c in CONN_COLS])

    def connection(self, connection_id: str) -> Optional[dict]:
        return _row(self._be.query_one("SELECT * FROM scm_connections WHERE connection_id=?",
                                       (connection_id,)))

    def connections(self, workspace_id: Optional[str]) -> List[dict]:
        if workspace_id is None:
            rows = self._be.query_all("SELECT * FROM scm_connections ORDER BY created_at, connection_id")
        else:
            rows = self._be.query_all("SELECT * FROM scm_connections WHERE workspace_id=? "
                                      "ORDER BY created_at, connection_id", (workspace_id,))
        return [dict(r) for r in rows]

    def app_registered(self, provider: str, host: str, app_id: str) -> bool:
        return self._be.query_one(
            "SELECT 1 FROM scm_connections WHERE provider=? AND host=? AND app_id=?",
            (provider, host, app_id)) is not None

    def delete_connection(self, connection_id: str) -> None:
        self._be.execute("DELETE FROM scm_connections WHERE connection_id=?", (connection_id,))

    # ── bindings ──
    def insert_binding(self, row: dict) -> None:
        ph = ",".join("?" * len(BIND_COLS))
        self._be.execute(f"INSERT INTO scm_bindings({','.join(BIND_COLS)}) VALUES({ph})",
                         [row.get(c) for c in BIND_COLS])

    def binding(self, binding_id: str) -> Optional[dict]:
        return _row(self._be.query_one("SELECT * FROM scm_bindings WHERE binding_id=?",
                                       (binding_id,)))

    def bindings(self, workspace_id: Optional[str], connection_id: Optional[str] = None) -> List[dict]:
        sql, args = "SELECT * FROM scm_bindings WHERE 1=1", []
        if workspace_id is not None:
            sql += " AND workspace_id=?"
            args.append(workspace_id)
        if connection_id:
            sql += " AND connection_id=?"
            args.append(connection_id)
        return [dict(r) for r in self._be.query_all(sql + " ORDER BY created_at, binding_id", args)]

    def repo_bound(self, provider: str, host: str, repo_key: str) -> bool:
        return self._be.query_one(
            "SELECT 1 FROM scm_bindings WHERE provider=? AND host=? AND repo_key=?",
            (provider, host, repo_key)) is not None

    def binding_for(self, connection_id: str, stable_id: str, repo_key: str) -> Optional[dict]:
        """The binding a verified event routes to: the SAME connection, the same stable
        id (installation / project / repository uuid) AND the same repository name. A
        rename or a transfer stops matching rather than matching something else."""
        return _row(self._be.query_one(
            "SELECT * FROM scm_bindings WHERE connection_id=? AND installation_id=? "
            "AND repo_key=?", (connection_id, stable_id, repo_key)))

    def delete_binding(self, binding_id: str) -> None:
        self._be.execute("DELETE FROM scm_bindings WHERE binding_id=?", (binding_id,))

    # ── the delivery ledger ──
    def claim_delivery(self, row: dict) -> Optional[int]:
        """Insert the delivery BEFORE acting on it. Its delivery id and its body digest
        are each unique per connection, so a retry, a redelivery and a replay of the same
        signed body under a fresh delivery id all lose the claim (None)."""
        ph = ",".join("?" * len(DELIVERY_COLS))
        try:
            return self._be.insert_returning_id(
                f"INSERT INTO scm_deliveries({','.join(DELIVERY_COLS)}) VALUES({ph})",
                [row.get(c) for c in DELIVERY_COLS])
        except Exception as e:                       # noqa: BLE001
            if cc._is_unique_violation(e):
                return None
            raise

    def finish_delivery(self, did: int, **fields) -> None:
        keys = [k for k in ("outcome", "detail", "binding_id", "account_id", "run_id", "event",
                            "repo") if k in fields]
        if keys:
            self._be.execute("UPDATE scm_deliveries SET %s WHERE id=?"
                             % ", ".join(f"{k}=?" for k in keys),
                             [fields[k] for k in keys] + [did])

    def deliveries(self, workspace_id: Optional[str], *, binding_id: Optional[str] = None,
                   limit: int = 200) -> List[dict]:
        sql, args = "SELECT * FROM scm_deliveries WHERE 1=1", []
        if workspace_id is not None:
            sql += " AND workspace_id=?"
            args.append(workspace_id)
        if binding_id:
            sql += " AND binding_id=?"
            args.append(binding_id)
        sql += " ORDER BY received_at DESC, id DESC LIMIT ?"
        args.append(int(limit))
        return [dict(r) for r in self._be.query_all(sql, args)]

    def prune_deliveries(self, before: int) -> int:
        return self._be.execute("DELETE FROM scm_deliveries WHERE received_at < ?",
                                (int(before),)).rowcount

    # ── runs ──
    def insert_run(self, row: dict) -> None:
        ph = ",".join("?" * len(RUN_COLS))
        self._be.execute(f"INSERT INTO scm_runs({','.join(RUN_COLS)}) VALUES({ph})",
                         [row.get(c) for c in RUN_COLS])

    def run(self, run_id: str) -> Optional[dict]:
        return _row(self._be.query_one("SELECT * FROM scm_runs WHERE run_id=?", (run_id,)))

    def update_run(self, run_id: str, now: int, **fields) -> None:
        keys = [k for k in fields if k in RUN_COLS and k not in ("run_id", "updated_at")]
        self._be.execute("UPDATE scm_runs SET %s, updated_at=? WHERE run_id=?"
                         % ", ".join(f"{k}=?" for k in keys),
                         [fields[k] for k in keys] + [int(now), run_id])

    def close_run(self, run_id: str, status: str, now: int, summary_json: Optional[str]) -> bool:
        """Compare-and-set ``dispatched`` → ``status``: exactly one completion (or one
        timeout) wins; a late second one is refused."""
        took = self._be.execute(
            "UPDATE scm_runs SET status=?, summary_json=?, completed_at=?, updated_at=? "
            "WHERE run_id=? AND status='dispatched'",
            (status, summary_json, int(now), int(now), run_id))
        return took.rowcount == 1

    def runs(self, workspace_id: Optional[str], *, binding_id: Optional[str] = None,
             limit: int = 100) -> List[dict]:
        sql, args = "SELECT * FROM scm_runs WHERE 1=1", []
        if workspace_id is not None:
            sql += " AND workspace_id=?"
            args.append(workspace_id)
        if binding_id:
            sql += " AND binding_id=?"
            args.append(binding_id)
        sql += " ORDER BY created_at DESC, run_id DESC LIMIT ?"
        args.append(int(limit))
        return [dict(r) for r in self._be.query_all(sql, args)]

    def open_runs_before(self, cutoff: int) -> List[dict]:
        return [dict(r) for r in self._be.query_all(
            "SELECT * FROM scm_runs WHERE status='dispatched' AND created_at < ? "
            "ORDER BY created_at, run_id LIMIT ?", (int(cutoff), SWEEP_BATCH))]

    def open_run_for(self, binding_id: str, head_sha: str, pr_number: Optional[int],
                     ref: str, since: int) -> Optional[dict]:
        return _row(self._be.query_one(
            "SELECT * FROM scm_runs WHERE binding_id=? AND head_sha=? AND ref=? AND "
            "COALESCE(pr_number, 0)=? AND status='dispatched' AND created_at >= ?",
            (binding_id, head_sha, ref, int(pr_number or 0), int(since))))

    def latest_comment_ref(self, binding_id: str, pr_number: int) -> Optional[str]:
        row = self._be.query_one(
            "SELECT comment_ref FROM scm_runs WHERE binding_id=? AND pr_number=? AND "
            "comment_ref IS NOT NULL ORDER BY created_at DESC, run_id DESC LIMIT 1",
            (binding_id, int(pr_number)))
        return row["comment_ref"] if row else None

    # ── run documents ──
    def add_run_doc(self, row: dict) -> bool:
        cols = ["run_id", "engine", "doc_id", "source_tool", "lane", "complete",
                "findings_json", "dropped", "received_at"]
        try:
            self._be.execute(f"INSERT INTO scm_run_docs({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
                             [row.get(c) for c in cols])
            return True
        except Exception as e:                       # noqa: BLE001
            if cc._is_unique_violation(e):
                return False
            raise

    def run_docs(self, run_id: str) -> List[dict]:
        out = []
        for r in self._be.query_all("SELECT * FROM scm_run_docs WHERE run_id=? ORDER BY engine",
                                    (run_id,)):
            d = dict(r)
            out.append({"engine": d["engine"], "doc_id": d["doc_id"],
                        "source_tool": d["source_tool"], "lane": d["lane"],
                        "complete": bool(d["complete"]), "dropped": int(d["dropped"] or 0),
                        "findings": json.loads(d["findings_json"] or "[]")})
        return out

    def count_run_docs(self, run_id: str) -> int:
        row = self._be.query_one("SELECT COUNT(*) AS n FROM scm_run_docs WHERE run_id=?", (run_id,))
        return int(row["n"]) if row else 0

    def prune_run_docs(self, before: int) -> int:
        """Drop the reduced findings of runs closed before ``before``. The run row (its
        verdict, and the comment it updates in place) stays."""
        return self._be.execute(
            "DELETE FROM scm_run_docs WHERE run_id IN (SELECT run_id FROM scm_runs WHERE "
            "status != 'dispatched' AND completed_at IS NOT NULL AND completed_at < ?)",
            (int(before),)).rowcount

    def has_run_doc(self, run_id: str, engine: str) -> bool:
        return self._be.query_one("SELECT 1 FROM scm_run_docs WHERE run_id=? AND engine=?",
                                  (run_id, engine)) is not None


# ═══════════════════════════════════════════════════════════════════════════════
#  GitHub App authentication (RS256, the key held only as a secret ref)
# ═══════════════════════════════════════════════════════════════════════════════
def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def load_app_key(pem: str):
    """The App's private key, or ScmError. RSA of at least 2048 bits: GitHub issues
    2048-bit keys, and a smaller one is not a key GitHub made."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
    except Exception:                                   # noqa: BLE001
        raise ScmError("the cryptography package is not installed; a GitHub App cannot "
                       "sign in")
    try:
        key = serialization.load_pem_private_key((pem or "").encode("utf-8"), password=None)
    except Exception:                                   # noqa: BLE001
        raise ScmError("the App private key is not an unencrypted PEM private key")
    if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
        raise ScmError("the App private key must be an RSA key of at least 2048 bits")
    return key


def github_app_jwt(app_id: str, private_key_pem: str, now: int) -> str:
    """The App's JWT (RS256): issued a minute in the past for clock drift, expiring nine
    minutes after ``now`` (GitHub allows at most ten), issued by the App id."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    key = load_app_key(private_key_pem)
    head = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = _b64url(json.dumps({"iat": int(now) - 60, "exp": int(now) + 540, "iss": str(app_id)},
                              separators=(",", ":")).encode())
    signing = f"{head}.{body}".encode("ascii")
    sig = key.sign(signing, padding.PKCS1v15(), hashes.SHA256())
    return f"{head}.{body}.{_b64url(sig)}"


# ═══════════════════════════════════════════════════════════════════════════════
#  Provider clients over the connector seam
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass
class Resp:
    status: int
    data: object
    text: str


class ProviderCall(Exception):
    """A provider call that did not succeed; the message is already scrubbed."""


class _Api:
    def __init__(self, base: str, http: Callable, scrub: Sequence[str]):
        self.base = base.rstrip("/")
        self._http = http
        self._scrub = [s for s in scrub if s]

    def scrubbed(self, text: str) -> str:
        return cc._scrub(str(text or ""), *self._scrub) or ""

    def call(self, method: str, path: str, *, headers: Dict[str, str],
             json_body=None, form: Optional[Dict[str, str]] = None, ok=(200, 201, 204)) -> Resp:
        url = self.base + path
        hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json", **headers}
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode("utf-8")
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        elif json_body is not None:
            hdrs["Content-Type"] = "application/json"
        try:
            r = self._http(url, headers=hdrs, json_body=json_body if form is None else None,
                           data=data, timeout=HTTP_TIMEOUT, method=method)
        except Exception as e:                          # noqa: BLE001
            raise ProviderCall(self.scrubbed(f"{method} {path}: {type(e).__name__}: {e}")[:300])
        status = int(getattr(r, "status_code", 0) or 0)
        text = str(getattr(r, "text", "") or "")
        try:
            data_out = json.loads(text) if text.strip() else {}
        except ValueError:
            data_out = {}
        if status not in ok:
            msg = ""
            if isinstance(data_out, dict):
                msg = str(data_out.get("message") or data_out.get("error") or "")
                if isinstance(data_out.get("error"), dict):
                    msg = str(data_out["error"].get("message") or "")
            raise ProviderCall(self.scrubbed(f"{method} {path}: HTTP {status}"
                                             + (f": {msg}" if msg else ""))[:300])
        return Resp(status, data_out, text)


class GitHubApi(_Api):
    """A GitHub App: a JWT for the App itself, then an installation token per operation,
    for one repository and the permissions that operation needs."""

    def __init__(self, base: str, app_id: str, private_key_pem: str, http: Callable, now: int):
        super().__init__(base, http, [private_key_pem])
        self.app_id, self._pem, self._now = str(app_id), private_key_pem, int(now)

    def _h(self, token: str) -> Dict[str, str]:
        return {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": GITHUB_API_VERSION}

    def _jwt(self) -> str:
        t = github_app_jwt(self.app_id, self._pem, self._now)
        self._scrub.append(t)
        return t

    def app(self) -> dict:
        return self.call("GET", "/app", headers=self._h(self._jwt())).data or {}

    def repo_installation(self, repo: str) -> dict:
        owner, name = repo.split("/", 1)
        return self.call("GET", f"/repos/{_q(owner)}/{_q(name)}/installation",
                         headers=self._h(self._jwt())).data or {}

    def installation_token(self, installation_id: str, repo: str, permissions: Dict[str, str]) -> str:
        """A token for ONE repository with exactly ``permissions``. GitHub answers with
        what it granted; anything broader than asked, or another repository, is refused."""
        name = repo.split("/", 1)[1]
        r = self.call("POST", f"/app/installations/{_q(installation_id)}/access_tokens",
                      headers=self._h(self._jwt()),
                      json_body={"repositories": [name], "permissions": dict(permissions)})
        d = r.data if isinstance(r.data, dict) else {}
        token = str(d.get("token") or "")
        if not token:
            raise ProviderCall("GitHub returned no installation token")
        self._scrub.append(token)
        granted = d.get("permissions") or {}
        # GitHub adds ``metadata: read`` to every installation token (it is mandatory for
        # an App); anything else beyond what was asked, or a higher level, is refused.
        allowed = {"metadata": "read", **permissions}
        beyond = sorted(k for k, v in (granted.items() if isinstance(granted, dict) else ())
                        if _perm_rank(v) > _perm_rank(allowed.get(k)))
        if beyond:
            raise ProviderCall("GitHub granted permissions beyond those requested: "
                               + ", ".join(beyond))
        repos = [str(x.get("name") or "") for x in (d.get("repositories") or []) if isinstance(x, dict)]
        if repos and [x.lower() for x in repos] != [name.lower()]:
            raise ProviderCall("GitHub scoped the token to another repository")
        return token

    def dispatch(self, token: str, repo: str, *, how: str, workflow: str, ref: str,
                 inputs: Dict[str, str]) -> None:
        owner, name = repo.split("/", 1)
        if how == "repository_dispatch":
            self.call("POST", f"/repos/{_q(owner)}/{_q(name)}/dispatches", headers=self._h(token),
                      json_body={"event_type": "overwatch-scan",
                                 "client_payload": {**inputs, "overwatch_ref": ref}})
            return
        self.call("POST", f"/repos/{_q(owner)}/{_q(name)}/actions/workflows/{_q(workflow)}/dispatches",
                  headers=self._h(token), json_body={"ref": ref, "inputs": inputs})

    def create_check(self, token: str, repo: str, body: dict) -> str:
        owner, name = repo.split("/", 1)
        d = self.call("POST", f"/repos/{_q(owner)}/{_q(name)}/check-runs", headers=self._h(token),
                      json_body=body).data or {}
        return str(d.get("id") or "")

    def update_check(self, token: str, repo: str, check_id: str, body: dict) -> None:
        owner, name = repo.split("/", 1)
        self.call("PATCH", f"/repos/{_q(owner)}/{_q(name)}/check-runs/{_q(check_id)}",
                  headers=self._h(token), json_body=body)

    def changed_lines(self, token: str, repo: str, pr: int) -> Tuple[Dict[str, Set[int]], bool]:
        """{path: added line numbers} for a pull request, and whether every page was read."""
        owner, name = repo.split("/", 1)
        out: Dict[str, Set[int]] = {}
        for page in range(1, MAX_PR_FILE_PAGES + 1):
            d = self.call("GET", f"/repos/{_q(owner)}/{_q(name)}/pulls/{int(pr)}/files"
                                 f"?per_page=100&page={page}", headers=self._h(token)).data
            if not isinstance(d, list):
                return out, False
            for f in d:
                if isinstance(f, dict) and f.get("filename"):
                    out[str(f["filename"])] = S.parse_patch_added_lines(str(f.get("patch") or ""))
            if len(d) < 100:
                return out, True
        return out, False

    def upsert_comment(self, token: str, repo: str, pr: int, body: str,
                       existing: Optional[str]) -> str:
        owner, name = repo.split("/", 1)
        if existing:
            try:
                self.call("PATCH", f"/repos/{_q(owner)}/{_q(name)}/issues/comments/{_q(existing)}",
                          headers=self._h(token), json_body={"body": body})
                return existing
            except ProviderCall as e:
                if "HTTP 404" not in str(e):
                    raise
        d = self.call("POST", f"/repos/{_q(owner)}/{_q(name)}/issues/{int(pr)}/comments",
                      headers=self._h(token), json_body={"body": body}).data or {}
        return str(d.get("id") or "")


class GitLabApi(_Api):
    def __init__(self, base: str, token: str, http: Callable):
        super().__init__(base.rstrip("/") + "/api/v4", http, [token])
        self._token = token

    def _h(self) -> Dict[str, str]:
        return {"PRIVATE-TOKEN": self._token}

    def project(self, project_id: str) -> dict:
        return self.call("GET", f"/projects/{_q(project_id)}", headers=self._h()).data or {}

    def trigger(self, project_id: str, trigger_token: str, ref: str, variables: Dict[str, str]) -> None:
        self._scrub.append(trigger_token)
        form = {"token": trigger_token, "ref": ref}
        for k, v in variables.items():
            form[f"variables[{k}]"] = v
        self.call("POST", f"/projects/{_q(project_id)}/trigger/pipeline", headers={}, form=form)

    def status(self, project_id: str, sha: str, *, state: str, description: str, ref: str,
               url: str) -> None:
        body = {"state": state, "name": "overwatch", "description": description[:255], "ref": ref}
        if url and len(url) <= 255:
            body["target_url"] = url
        self.call("POST", f"/projects/{_q(project_id)}/statuses/{_q(sha)}", headers=self._h(),
                  json_body=body)

    def upsert_note(self, project_id: str, iid: int, body: str, existing: Optional[str]) -> str:
        if existing:
            try:
                self.call("PUT", f"/projects/{_q(project_id)}/merge_requests/{int(iid)}/notes/{_q(existing)}",
                          headers=self._h(), json_body={"body": body})
                return existing
            except ProviderCall as e:
                if "HTTP 404" not in str(e):
                    raise
        d = self.call("POST", f"/projects/{_q(project_id)}/merge_requests/{int(iid)}/notes",
                      headers=self._h(), json_body={"body": body}).data or {}
        return str(d.get("id") or "")


class BitbucketApi(_Api):
    def __init__(self, base: str, token: str, http: Callable):
        super().__init__(base.rstrip("/") + "/2.0", http, [token])
        self._token = token

    def _h(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self._token}"}

    def _repo(self, repo: str) -> str:
        ws, slug = repo.split("/", 1)
        return f"/repositories/{_q(ws)}/{_q(slug)}"

    def repository(self, repo: str) -> dict:
        return self.call("GET", self._repo(repo), headers=self._h()).data or {}

    def run_pipeline(self, repo: str, *, ref: str, sha: str, pipeline: str,
                     variables: Dict[str, str]) -> None:
        target = {"type": "pipeline_ref_target", "ref_type": "branch", "ref_name": ref,
                  "selector": {"type": "custom", "pattern": pipeline}}
        # Bitbucket's webhooks name a commit by a 12-character prefix. The pipeline is
        # pinned to the commit only when the hub holds the full id; otherwise it runs the
        # branch's head, the runner reports the commit it scanned, and the gate refuses
        # to call a run of another commit a pass (cnapp_scm._sha_matches).
        if re.fullmatch(r"[0-9a-f]{40}", sha or ""):
            target["commit"] = {"type": "commit", "hash": sha}
        self.call("POST", self._repo(repo) + "/pipelines", headers=self._h(), json_body={
            "target": target,
            "variables": [{"key": k, "value": v} for k, v in variables.items()]})

    def status(self, repo: str, sha: str, *, state: str, description: str, url: str,
               ref: str) -> None:
        self.call("POST", self._repo(repo) + f"/commit/{_q(sha)}/statuses/build",
                  headers=self._h(), json_body={"key": STATUS_KEY, "state": state,
                                                "name": CHECK_NAME, "refname": ref,
                                                "description": description[:255],
                                                "url": url or "https://overwatch.local/"})

    def upsert_comment(self, repo: str, pr: int, body: str, existing: Optional[str]) -> str:
        if existing:
            try:
                self.call("PUT", self._repo(repo) + f"/pullrequests/{int(pr)}/comments/{_q(existing)}",
                          headers=self._h(), json_body={"content": {"raw": body}})
                return existing
            except ProviderCall as e:
                if "HTTP 404" not in str(e):
                    raise
        d = self.call("POST", self._repo(repo) + f"/pullrequests/{int(pr)}/comments",
                      headers=self._h(), json_body={"content": {"raw": body}}).data or {}
        return str(d.get("id") or "")


def _q(part) -> str:
    return urllib.parse.quote(str(part), safe="")


def normalize_api_url(provider: str, url: Optional[str]) -> Tuple[str, str]:
    """(api base, host). Empty → the provider's cloud API. A self-hosted base (GitHub
    Enterprise Server's ``/api/v3`` root, a GitLab self-managed root) must be
    https with a host and nothing that could carry a credential or reshape a request.
    Bitbucket here is Bitbucket Cloud only: Data Center is a different API."""
    if not url:
        base = DEFAULT_API[provider]
    else:
        if provider == "bitbucket":
            raise ScmError("Bitbucket connections are Bitbucket Cloud only; leave api_url empty")
        base = str(url).strip().rstrip("/")
    p = urllib.parse.urlsplit(base)
    if p.scheme != "https" or not p.hostname:
        raise ScmError("api_url must be an https:// URL with a host")
    if p.username or p.password or p.query or p.fragment or "@" in p.netloc:
        raise ScmError("api_url must not carry credentials, a query or a fragment")
    if (not re.fullmatch(r"(/[A-Za-z0-9._~-]+)*", p.path or "")
            or any(set(seg) == {"."} for seg in (p.path or "").split("/") if seg)):
        raise ScmError("api_url path may hold only plain segments")
    return base, p.hostname.lower().rstrip(".")


# ═══════════════════════════════════════════════════════════════════════════════
#  The service
# ═══════════════════════════════════════════════════════════════════════════════
class ScmService:
    """The SCM integration over a ``PlatformService`` (its clock, secret seams, egress
    seam, account gates and ingest path)."""

    def __init__(self, svc, store: ScmStore, *, id_gen: Optional[Callable[[str], str]] = None):
        self.svc = svc
        self.store = store
        self._id = id_gen or (lambda prefix: prefix + _secrets.token_hex(
            16 if prefix == "scmr-" else 8))
        self._lock = threading.Lock()
        self._hits: Dict[str, Tuple[int, int]] = {}
        self._secret_cache: Dict[str, Tuple[float, str]] = {}

    # ── seams ──
    def _now(self) -> int:
        return int(self.svc.clock())

    def _read(self, ref: Optional[str]) -> str:
        if not ref:
            raise ScmUnavailable("no secret reference")
        reader = getattr(self.svc, "secret_reader", None)
        if reader is None:
            raise ScmUnavailable("no secret reader is wired on this hub")
        try:
            value = reader(ref)
        except Exception as e:                          # noqa: BLE001
            raise ScmUnavailable(f"the secret store could not be read ({type(e).__name__})")
        if not value:
            raise ScmUnavailable("the secret store returned nothing")
        return str(value)

    def _read_cached(self, ref: str) -> str:
        t = time.monotonic()
        hit = self._secret_cache.get(ref)
        if hit and t - hit[0] < SECRET_CACHE_SECONDS:
            return hit[1]
        value = self._read(ref)
        self._secret_cache[ref] = (t, value)
        return value

    def _write(self, name: str, plaintext: str) -> str:
        writer = getattr(self.svc, "secret_writer", None)
        if writer is None:
            raise ScmError("no secret store is configured on this hub")
        try:
            return cc.store_secret(name, plaintext, secret_writer=writer)
        except ValueError as e:
            raise ScmError(str(e))

    @property
    def _http(self):
        return self.svc.http_post

    def _link(self, account_id: str) -> str:
        base = (getattr(self.svc, "hub_base", "") or "").rstrip("/")
        return f"{base}/findings?scope={_q(account_id)}" if base else ""

    def webhook_path(self, provider: str, connection_id: str) -> str:
        path = f"/api/scm/{provider}/webhook?connection={connection_id}"
        base = (getattr(self.svc, "hub_base", "") or "").rstrip("/")
        return base + path

    def _api(self, conn: dict):
        if conn["provider"] == "github":
            return GitHubApi(conn["api_url"], conn["app_id"], self._read(conn["credential_ref"]),
                             self._http, self._now())
        if conn["provider"] == "gitlab":
            return GitLabApi(conn["api_url"], self._read(conn["credential_ref"]), self._http)
        return BitbucketApi(conn["api_url"], self._read(conn["credential_ref"]), self._http)

    # ── views (never a ref, never a secret) ──
    def connection_view(self, c: dict) -> dict:
        return {"connection_id": c["connection_id"], "provider": c["provider"], "name": c["name"],
                "api_url": c["api_url"], "app_id": c["app_id"] or None,
                "webhook_mode": c["webhook_mode"], "credential_configured": bool(c["credential_ref"]),
                "webhook_secret_configured": bool(c["webhook_secret_ref"]),
                "webhook_url": self.webhook_path(c["provider"], c["connection_id"]),
                "created_by": c.get("created_by"), "created_at": c["created_at"]}

    @staticmethod
    def binding_view(b: dict) -> dict:
        return {"binding_id": b["binding_id"], "connection_id": b["connection_id"],
                "provider": b["provider"], "repo": b["repo"],
                "installation_id": b["installation_id"], "account_id": b["account_id"],
                "config": json.loads(b["config_json"]), "enabled": bool(b["enabled"]),
                "trigger_token_configured": bool(b.get("trigger_ref")),
                "created_by": b.get("created_by"), "created_at": b["created_at"]}

    @staticmethod
    def run_view(r: dict) -> dict:
        v = json.loads(r["verdict_json"]) if r.get("verdict_json") else None
        return {"run_id": r["run_id"], "binding_id": r["binding_id"], "account_id": r["account_id"],
                "provider": r["provider"], "repo": r["repo"], "event": r["event"], "ref": r["ref"],
                "base_branch": r["base_branch"], "head_sha": r["head_sha"],
                "pr_number": r["pr_number"], "mode": r["mode"], "fail_on": r["fail_on"],
                "status": r["status"], "dispatch_detail": r.get("dispatch_detail"),
                "conclusion": (v or {}).get("conclusion"), "exit_code": (v or {}).get("exit_code"),
                "verified": (v or {}).get("verified"), "headline": (v or {}).get("headline"),
                "decoration_status": r.get("decoration_status"),
                "decoration_detail": r.get("decoration_detail"),
                "created_at": r["created_at"], "completed_at": r.get("completed_at")}

    @staticmethod
    def delivery_view(d: dict) -> dict:
        return {k: d.get(k) for k in ("id", "provider", "delivery_id", "event", "repo",
                                      "binding_id", "account_id", "run_id", "outcome",
                                      "detail", "received_at", "connection_id")}

    # ── connections ──
    def create_connection(self, workspace_id: str, body: dict, *, created_by: str = "") -> dict:
        provider = str(body.get("provider") or "")
        if provider not in S.PROVIDERS:
            raise ScmError(f"provider must be one of {', '.join(S.PROVIDERS)}")
        name = str(body.get("name") or "").strip()
        if not 1 <= len(name) <= 80:
            raise ScmError("name must be 1 to 80 characters")
        api_url, host = normalize_api_url(provider, body.get("api_url"))
        credential = str(body.get("credential") or "")
        webhook_secret = str(body.get("webhook_secret") or "")
        if len(webhook_secret) < 16:
            raise ScmError("webhook_secret must be at least 16 characters")
        mode = "hmac"
        app_id = ""
        if provider == "gitlab":
            mode = str(body.get("webhook_mode") or "signing")
            if mode not in S.GITLAB_MODES:
                raise ScmError("webhook_mode must be 'signing' (recommended) or 'token'")
            if mode == "signing":
                try:
                    S._signing_key(webhook_secret)
                except S.WebhookRejected:
                    raise ScmError("a GitLab signing token is the whsec_ value GitLab shows")
        elif body.get("webhook_mode") not in (None, "", "hmac"):
            raise ScmError("webhook_mode applies to GitLab connections only")
        if provider == "github":
            app_id = str(body.get("app_id") or "")
            if not re.fullmatch(r"[0-9]{1,20}", app_id):
                raise ScmError("app_id must be the GitHub App's numeric id")
            load_app_key(credential)
            if self.store.app_registered(provider, host, app_id):
                raise ScmConflict("this GitHub App is already registered on this hub")
            # Proof of control: only the holder of the App's private key can sign in as it.
            try:
                app = GitHubApi(api_url, app_id, credential, self._http, self._now()).app()
            except ProviderCall as e:
                raise ScmError(f"the GitHub App could not be verified: {e}")
            if str(app.get("id") or "") != app_id:
                raise ScmError("the private key signs in as a different GitHub App")
        elif body.get("app_id"):
            raise ScmError("app_id applies to GitHub connections only")
        elif len(credential) < 8:
            raise ScmError("credential (the access token) is required")
        cid = self._id("scmc-")
        now = self._now()
        row = {"connection_id": cid, "workspace_id": workspace_id, "provider": provider,
               "name": name, "api_url": api_url, "host": host, "app_id": app_id,
               "webhook_mode": mode,
               "credential_ref": self._write(f"scm-{cid}-credential", credential),
               "webhook_secret_ref": self._write(f"scm-{cid}-webhook", webhook_secret),
               "created_by": created_by or None, "created_at": now, "updated_at": now}
        try:
            self.store.insert_connection(row)
        except Exception as e:                          # noqa: BLE001
            if cc._is_unique_violation(e):
                raise ScmConflict("this connection already exists")
            raise
        return self.connection_view(row)

    def _conn_in(self, connection_id: str, workspace_id: Optional[str]) -> dict:
        c = self.store.connection(connection_id) if _CONN_ID.match(connection_id or "") else None
        if c is None or (workspace_id is not None and c["workspace_id"] != workspace_id):
            raise ScmNotFound("connection not found")
        return c

    def list_connections(self, workspace_id: Optional[str]) -> List[dict]:
        return [self.connection_view(c) for c in self.store.connections(workspace_id)]

    def delete_connection(self, connection_id: str, workspace_id: Optional[str]) -> None:
        self._conn_in(connection_id, workspace_id)
        if self.store.bindings(None, connection_id):
            raise ScmConflict("delete this connection's repository bindings first")
        self.store.delete_connection(connection_id)

    # ── bindings ──
    def create_binding(self, workspace_id: str, body: dict, *, created_by: str = "",
                       is_superadmin: bool = False) -> dict:
        conn = self._conn_in(str(body.get("connection_id") or ""), workspace_id)
        provider = conn["provider"]
        repo = str(body.get("repo") or "").strip().strip("/")
        if not _REPO[provider].match(repo):
            raise ScmError(f"repo is not a valid {provider} repository full name")
        stable = str(body.get("installation_id") or "").strip()
        if provider == "bitbucket":
            stable = stable.lower()
        if not _STABLE[provider].match(stable):
            raise ScmError(f"installation_id must be {_STABLE_HINT[provider]}")
        account = str(body.get("account_id") or "")
        if not _ACCOUNT.match(account) or not self.svc.account_accepts_ingest(
                account, workspace_id=conn["workspace_id"], is_superadmin=False):
            raise ScmNotFound("account not found")
        try:
            config = S.validate_config(provider, body.get("config"))
        except ValueError as e:
            raise ScmError(str(e))
        trigger = body.get("trigger_token")
        if provider == "gitlab":
            if not trigger or len(str(trigger)) < 8:
                raise ScmError("trigger_token (the project's pipeline trigger token) is required")
        elif trigger:
            raise ScmError("trigger_token applies to GitLab bindings only")
        key = S.repo_key(repo)
        if self.store.repo_bound(provider, conn["host"], key):
            raise ScmConflict("this repository is already bound")
        bid = self._id("scmb-")
        now = self._now()
        row = {"binding_id": bid, "connection_id": conn["connection_id"],
               "workspace_id": conn["workspace_id"], "provider": provider, "host": conn["host"],
               "repo": repo, "repo_key": key, "installation_id": stable, "account_id": account,
               "config_json": json.dumps(config, sort_keys=True),
               "trigger_ref": (self._write(f"scm-{bid}-trigger", str(trigger))
                               if provider == "gitlab" else None),
               "enabled": 1, "created_by": created_by or None, "created_at": now, "updated_at": now}
        try:
            self.store.insert_binding(row)
        except Exception as e:                          # noqa: BLE001
            if cc._is_unique_violation(e):
                raise ScmConflict("this repository is already bound")
            raise
        return self.binding_view(row)

    def binding_in(self, binding_id: str, workspace_id: Optional[str]) -> dict:
        b = self.store.binding(binding_id) if _BIND_ID.match(binding_id or "") else None
        if b is None or (workspace_id is not None and b["workspace_id"] != workspace_id):
            raise ScmNotFound("binding not found")
        return b

    def list_bindings(self, workspace_id: Optional[str]) -> List[dict]:
        return [self.binding_view(b) for b in self.store.bindings(workspace_id)]

    def delete_binding(self, binding_id: str, workspace_id: Optional[str]) -> None:
        self.binding_in(binding_id, workspace_id)
        self.store.delete_binding(binding_id)

    def test_binding(self, binding_id: str, workspace_id: Optional[str]) -> dict:
        """Read-only checks of a binding against its provider. Nothing is triggered and
        nothing is written: a trigger token cannot be tested without starting a pipeline,
        and this says so rather than pretending."""
        b = self.binding_in(binding_id, workspace_id)
        conn = self._conn_in(b["connection_id"], None)
        cfg = json.loads(b["config_json"])
        checks: List[dict] = []
        warnings: List[str] = []
        perms: Dict[str, str] = {}

        def check(name, fn):
            try:
                detail = fn()
                checks.append({"check": name, "ok": True, "detail": detail or "ok"})
            except (ProviderCall, ScmError, ScmUnavailable, ValueError, KeyError) as e:
                checks.append({"check": name, "ok": False, "detail": str(e)[:300]})

        try:
            api = self._api(conn)
        except (ScmError, ScmUnavailable) as e:
            return {"binding_id": binding_id, "ok": False,
                    "checks": [{"check": "credentials", "ok": False, "detail": str(e)}],
                    "warnings": [], "permissions": {}}
        if conn["provider"] == "github":
            def inst():
                d = api.repo_installation(b["repo"])
                if str(d.get("id") or "") != b["installation_id"]:
                    raise ScmError("the App's installation on this repository is "
                                   f"{d.get('id')}, not {b['installation_id']}")
                perms.update({str(k): str(v) for k, v in (d.get("permissions") or {}).items()})
                return "the App is installed on the repository with this installation id"
            check("installation", inst)
            need = dict(GITHUB_REQUIRED)
            if cfg.get("github_dispatch") == "repository_dispatch":
                need.pop("actions")
                need["contents"] = "write"
            if any("push" in r["events"] for r in cfg["rules"]) and "contents" not in need:
                need["contents"] = "read"
            if perms:
                missing = [f"{k}: {v}" for k, v in sorted(need.items())
                           if not _perm_at_least(perms.get(k), v)]
                extra = [f"{k}: {v}" for k, v in sorted(perms.items())
                         if k not in need or _perm_rank(v) > _perm_rank(need[k])]
                checks.append({"check": "permissions", "ok": not missing,
                               "detail": ("missing " + ", ".join(missing)) if missing
                               else "the installation holds every permission MonitorCloud uses"})
                if extra:
                    warnings.append("the installation holds more than MonitorCloud asks for: "
                                    + ", ".join(extra) + ". MonitorCloud's tokens never request "
                                    "them, but the App could be narrowed.")
                if cfg.get("github_dispatch") == "repository_dispatch":
                    warnings.append("repository_dispatch needs Contents write; "
                                    "workflow_dispatch needs only Actions write")
        elif conn["provider"] == "gitlab":
            def proj():
                d = api.project(b["installation_id"])
                if S.repo_key(str(d.get("path_with_namespace") or "")) != b["repo_key"]:
                    raise ScmError("project %s is %s, not %s" % (
                        b["installation_id"], d.get("path_with_namespace"), b["repo"]))
                p = d.get("permissions") or {}
                lvl = max(int((p.get("project_access") or {}).get("access_level") or 0),
                          int((p.get("group_access") or {}).get("access_level") or 0))
                if lvl and lvl < 30:
                    raise ScmError("the token's user is below Developer on this project: "
                                   "GitLab will refuse the commit status")
                return "the token reads the project"
            check("project", proj)
            warnings.append("the pipeline trigger token is not tested: testing it would start "
                            "a pipeline")
        else:
            def repo():
                d = api.repository(b["repo"])
                if str(d.get("uuid") or "").lower() != b["installation_id"]:
                    raise ScmError("the repository's uuid is %s, not %s"
                                   % (d.get("uuid"), b["installation_id"]))
                return "the token reads the repository"
            check("repository", repo)
        return {"binding_id": binding_id, "ok": all(c["ok"] for c in checks), "checks": checks,
                "warnings": warnings, "permissions": perms}

    # ── lists ──
    def list_deliveries(self, workspace_id: Optional[str], binding_id: Optional[str] = None,
                        limit: int = 200) -> List[dict]:
        return [self.delivery_view(d) for d in
                self.store.deliveries(workspace_id, binding_id=binding_id, limit=limit)]

    def list_runs(self, workspace_id: Optional[str], binding_id: Optional[str] = None,
                  limit: int = 100) -> List[dict]:
        return [self.run_view(r) for r in self.store.runs(workspace_id, binding_id=binding_id,
                                                          limit=limit)]

    # ── webhook intake ──
    def _rate(self, connection_id: str) -> None:
        minute = self._now() // 60
        with self._lock:
            m, n = self._hits.get(connection_id, (minute, 0))
            n = n + 1 if m == minute else 1
            self._hits[connection_id] = (minute, n)
            if len(self._hits) > 10000:
                self._hits = {k: v for k, v in self._hits.items() if v[0] == minute}
        if n > WEBHOOK_RATE_PER_MINUTE:
            raise ScmRateLimited("too many webhook requests for this connection")

    def receive_webhook(self, provider: str, connection_id: str, headers: Mapping[str, str],
                        body: bytes) -> dict:
        """Verify, record, route, dispatch. The signature is checked with the named
        connection's own secret BEFORE the body is parsed; an unknown connection and a
        bad signature are the same refusal."""
        if provider not in S.PROVIDERS:
            raise ScmNotFound("unknown provider")
        cid = connection_id or ""
        if not _CONN_ID.match(cid):
            raise S.WebhookRejected("unknown connection")
        self._rate(cid)
        conn = self.store.connection(cid)
        if conn is None or conn["provider"] != provider:
            raise S.WebhookRejected("unknown connection")
        secret = self._read_cached(conn["webhook_secret_ref"])
        now = self._now()
        S.verify(provider, body, headers, secret, mode=conn["webhook_mode"], now=now)
        if provider == "github":
            target = S.header(headers, "X-GitHub-Hook-Installation-Target-ID").strip()
            if target and target != conn["app_id"]:
                raise S.WebhookRejected("delivery from another GitHub App")
        # A SUSPENDED OR ARCHIVED WORKSPACE STARTS NO PIPELINE (review 2026-11-22, A-3).
        # After the signature, so only the repository's own provider learns it, and
        # before anything is written: the delivery is refused, not recorded as handled.
        block = getattr(self.svc, "workspace_block", None)
        why = block(conn["workspace_id"]) if callable(block) else None
        if why:
            raise ScmHeld(why)
        event = S.event_name(provider, headers)[:80]
        did = self.store.claim_delivery({
            "connection_id": cid, "workspace_id": conn["workspace_id"], "provider": provider,
            "delivery_id": S.delivery_id(provider, headers, body),
            "body_sha256": S.body_digest(body), "event": event, "outcome": "received",
            "received_at": now})
        if did is None:
            return {"outcome": "duplicate", "runs": 0}
        try:
            payload = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self.store.finish_delivery(did, outcome="malformed", detail="the body is not JSON")
            raise ScmError("the body is not JSON")
        events, notes = S.parse_events(provider, headers, payload)
        if not events:
            out = "ping" if notes == ["ping"] else "ignored"
            self.store.finish_delivery(did, outcome=out, detail="; ".join(notes)[:500] or None,
                                       repo=_payload_repo(provider, payload))
            return {"outcome": out, "runs": 0}
        results = [self._route(conn, e, now) for e in events]
        runs = [r for r in results if r.get("run_id")]
        first = runs[0] if runs else results[0]
        outcomes = sorted({r["outcome"] for r in results})
        detail = "; ".join(dict.fromkeys([r["detail"] for r in results if r.get("detail")] + notes))
        self.store.finish_delivery(did, outcome=",".join(outcomes), detail=detail[:500] or None,
                                   repo=events[0].repo, binding_id=first.get("binding_id"),
                                   account_id=first.get("account_id"), run_id=first.get("run_id"))
        return {"outcome": ",".join(outcomes), "runs": len(runs)}

    def _route(self, conn: dict, e: S.ScmEvent, now: int) -> dict:
        b = self.store.binding_for(conn["connection_id"], e.stable_id, e.repo_key)
        if b is None:
            return {"outcome": "unbound", "detail": "the repository is not bound to a "
                    "workspace; acknowledged and ignored"}
        base = {"binding_id": b["binding_id"], "account_id": b["account_id"]}
        if not b["enabled"]:
            return {**base, "outcome": "ignored", "detail": "the binding is disabled"}
        if b["workspace_id"] != conn["workspace_id"]:
            return {**base, "outcome": "refused", "detail": "binding and connection disagree"}
        if S.stale(e, now):
            return {**base, "outcome": "stale", "detail": "the event is older than the replay window"}
        if e.fork:
            return {**base, "outcome": "ignored", "detail": "a pull request from a fork: the hub "
                    "never asks a pipeline holding secrets to scan a fork's code"}
        cfg = json.loads(b["config_json"])
        rule = S.match_rule(cfg, e)
        if rule is None:
            return {**base, "outcome": "ignored",
                    "detail": f"no branch rule covers {e.kind} on {e.base_branch}"}
        if not self.svc.account_accepts_ingest(b["account_id"], workspace_id=b["workspace_id"],
                                               is_superadmin=False):
            return {**base, "outcome": "refused", "detail": "the bound account no longer "
                    "accepts ingest in this workspace"}
        since = now - int(cfg.get("timeout_minutes", 60)) * 60
        if self.store.open_run_for(b["binding_id"], e.head_sha, e.pr_number, e.ref, since):
            return {**base, "outcome": "duplicate-run",
                    "detail": "a run for this commit is already open"}
        run_id = self._id("scmr-")
        run = {"run_id": run_id, "binding_id": b["binding_id"], "workspace_id": b["workspace_id"],
               "account_id": b["account_id"], "provider": b["provider"], "repo": b["repo"],
               "event": e.kind, "ref": e.ref, "base_branch": e.base_branch,
               "head_sha": e.head_sha, "pr_number": e.pr_number, "mode": rule["mode"],
               "fail_on": rule["fail_on"], "status": "dispatched", "created_at": now,
               "updated_at": now}
        self.store.insert_run(run)
        self._pending(run, conn)
        try:
            self._dispatch(run, b, conn, rule, cfg)
        except (ProviderCall, ScmUnavailable, ScmError) as ex:
            detail = str(ex)[:300]
            self.store.update_run(run_id, self._now(), dispatch_detail=detail)
            if self.store.close_run(run_id, "dispatch_failed", self._now(), None):
                self._decorate(run_id)
            return {**base, "run_id": run_id, "outcome": "dispatch-failed", "detail": detail}
        return {**base, "run_id": run_id, "outcome": "triggered"}

    def _dispatch(self, run: dict, b: dict, conn: dict, rule: dict, cfg: dict) -> None:
        variables = {"OW_SCM_RUN": run["run_id"]}
        api = self._api(conn)
        if conn["provider"] == "github":
            how = cfg.get("github_dispatch", "workflow_dispatch")
            token = api.installation_token(b["installation_id"], b["repo"],
                                           GITHUB_DISPATCH_PERMS[how])
            api.dispatch(token, b["repo"], how=how, workflow=rule["pipeline"], ref=run["ref"],
                         inputs={"overwatch_run_id": run["run_id"],
                                 "overwatch_sha": run["head_sha"],
                                 "overwatch_pr": str(run["pr_number"] or "")})
        elif conn["provider"] == "gitlab":
            api.trigger(b["installation_id"], self._read(b["trigger_ref"]), run["ref"], variables)
        else:
            api.run_pipeline(b["repo"], ref=run["ref"], sha=run["head_sha"],
                             pipeline=rule["pipeline"], variables=variables)

    def _pending(self, run: dict, conn: dict) -> None:
        """A queued / pending status the moment a run is dispatched. Best effort: a status
        that could not be posted is recorded on the run, never a reason not to scan."""
        try:
            api = self._api(conn)
            b = self.store.binding(run["binding_id"])
            if conn["provider"] == "github":
                token = api.installation_token(b["installation_id"], run["repo"],
                                               {"checks": "write"})
                ref = api.create_check(token, run["repo"], {
                    "name": CHECK_NAME, "head_sha": run["head_sha"], "status": "queued",
                    "external_id": run["run_id"],
                    "output": {"title": "MonitorCloud: scan requested",
                               "summary": "Waiting for the pipeline to report. Until it "
                                          "does, nothing has been evaluated."}})
                self.store.update_run(run["run_id"], self._now(), check_ref=ref or None)
            elif conn["provider"] == "gitlab":
                api.status(b["installation_id"], run["head_sha"], state=S.PENDING["gitlab"],
                           description="MonitorCloud: scan requested", ref=run["ref"],
                           url=self._link(run["account_id"]))
            else:
                api.status(run["repo"], run["head_sha"], state=S.PENDING["bitbucket"],
                           description="MonitorCloud: scan requested",
                           url=self._link(run["account_id"]), ref=run["ref"])
        except (ProviderCall, ScmUnavailable, ScmError) as e:
            self.store.update_run(run["run_id"], self._now(), decoration_status="failed",
                                  decoration_detail=f"pending status: {e}"[:300])

    # ── the runner's side ──
    def _open_run(self, account_id: str, run_id: str, workspace_id: Optional[str]) -> dict:
        r = self.store.run(run_id) if RUN_ID_RE.match(run_id or "") else None
        if (r is None or r["account_id"] != account_id
                or (workspace_id is not None and r["workspace_id"] != workspace_id)):
            raise ScmNotFound("scan run not found")
        if r["status"] != "dispatched":
            raise ScmConflict(f"scan run is {r['status']}; it accepts no more documents")
        return r

    def ingest(self, account_id: str, run_id: str, *, engine: str, doc: dict,
               source_tool: Optional[str], target_resource: Optional[str],
               workspace_id: Optional[str],
               source_repo: Optional[str] = None, source_commit: Optional[str] = None,
               source_ref: Optional[str] = None) -> dict:
        """Ingest one runner document AND record, for this run only, what it found. The
        run's record is built from this document alone, so the pull request is decorated
        from its own commit's documents and never from the account's other rows."""
        self._open_run(account_id, run_id, workspace_id)
        if not S._ENGINE_RE.match(engine or ""):
            raise ScmError("scm_engine names the runner engine that produced the document")
        if self.store.has_run_doc(run_id, engine):
            raise ScmConflict(f"engine {engine} already delivered a document for this run")
        if self.store.count_run_docs(run_id) >= S.MAX_ENGINES:
            raise ScmConflict(f"a run takes documents from at most {S.MAX_ENGINES} engines")
        res, parsed, owned = self.svc.ingest_document_captured(
            account_id, doc=doc, source_tool=source_tool, target_resource=target_resource,
            source_repo=source_repo, source_commit=source_commit, source_ref=source_ref)
        tool = source_tool or (parsed.source_tool if parsed is not None else "") or ""
        secret = aws_ingest.is_secret_tool(tool) or S.category_for(engine) == "secrets"
        found = [S.reduce_sast(f, secret=secret) for f in (parsed.sast if parsed else [])]
        found += [S.reduce_vuln(m, suppressed=sup) for m, sup in (owned or [])]
        kept, dropped = S.keep_findings(found)
        complete = bool(parsed is not None and not parsed.coverage_gaps)
        if not self.store.add_run_doc({
                "run_id": run_id, "engine": engine, "doc_id": res.get("doc_id") or "",
                "source_tool": tool[:80], "lane": (parsed.lane if parsed else "")[:20],
                "complete": 1 if complete else 0, "findings_json": json.dumps(kept),
                "dropped": dropped, "received_at": self._now()}):
            raise ScmConflict(f"engine {engine} already delivered a document for this run")
        return {**res, "scm_run": run_id, "scm_engine": engine}

    def complete(self, account_id: str, run_id: str, summary: dict,
                 workspace_id: Optional[str]) -> dict:
        self._open_run(account_id, run_id, workspace_id)
        try:
            clean = S.validate_summary(summary)
        except ValueError as e:
            raise ScmError(str(e))
        if not self.store.close_run(run_id, "completed", self._now(),
                                    json.dumps(clean, sort_keys=True)):
            raise ScmConflict("scan run already closed")
        v = self._decorate(run_id)
        return {"run_id": run_id, "verdict": v.audit_record(), "exit_code": v.exit_code,
                "conclusion": json.loads(self.store.run(run_id)["verdict_json"])["conclusion"]}

    # ── decisions and decoration ──
    def verdict_for(self, run: dict) -> G.Verdict:
        b = self.store.binding(run["binding_id"])
        cfg = json.loads(b["config_json"]) if b else {}
        summary = json.loads(run["summary_json"]) if run.get("summary_json") else None
        facts = S.RunFacts(mode=run["mode"], fail_on=run["fail_on"], head_sha=run["head_sha"],
                           dispatched=run["status"] != "dispatch_failed",
                           dispatch_detail=run.get("dispatch_detail") or "",
                           summary=summary, docs=self.store.run_docs(run["run_id"]),
                           timed_out=run["status"] == "timed_out",
                           timeout_minutes=int(cfg.get("timeout_minutes", 60)))
        return S.decide(facts, run["base_branch"], self._now())

    def _decorate(self, run_id: str) -> G.Verdict:
        run = self.store.run(run_id)
        verdict = self.verdict_for(run)
        concl = S.conclusion(run["provider"], verdict)
        record = {**verdict.audit_record(), "conclusion": concl}
        self.store.update_run(run_id, self._now(), verdict_json=json.dumps(record, sort_keys=True))
        b = self.store.binding(run["binding_id"])
        if b is None:
            self.store.update_run(run_id, self._now(), decoration_status="skipped",
                                  decoration_detail="the binding was deleted")
            return verdict
        conn = self.store.connection(b["connection_id"])
        cfg = json.loads(b["config_json"])
        docs = self.store.run_docs(run_id)
        link = self._link(run["account_id"])
        notes: List[str] = []
        try:
            api = self._api(conn)
            if conn["provider"] == "github":
                self._decorate_github(api, run, b, cfg, verdict, concl, docs, link, notes)
            elif conn["provider"] == "gitlab":
                api.status(b["installation_id"], run["head_sha"], state=concl,
                           description=S.status_title(verdict), ref=run["ref"], url=link)
                if run["pr_number"] and cfg.get("comment", True):
                    ref = api.upsert_note(b["installation_id"], run["pr_number"],
                                          self._comment(run, verdict, docs, link),
                                          self.store.latest_comment_ref(b["binding_id"], run["pr_number"]))
                    self.store.update_run(run_id, self._now(), comment_ref=ref or None)
            else:
                api.status(run["repo"], run["head_sha"], state=concl,
                           description=S.status_title(verdict), url=link, ref=run["ref"])
                if run["pr_number"] and cfg.get("comment", True):
                    ref = api.upsert_comment(run["repo"], run["pr_number"],
                                             self._comment(run, verdict, docs, link),
                                             self.store.latest_comment_ref(b["binding_id"], run["pr_number"]))
                    self.store.update_run(run_id, self._now(), comment_ref=ref or None)
            self.store.update_run(run_id, self._now(), decoration_status="posted",
                                  decoration_detail="; ".join(notes)[:300] or None)
        except (ProviderCall, ScmUnavailable, ScmError) as e:
            self.store.update_run(run_id, self._now(), decoration_status="failed",
                                  decoration_detail=str(e)[:300])
        return verdict

    def _comment(self, run, verdict, docs, link) -> str:
        return S.render_comment(binding_id=run["binding_id"], head_sha=run["head_sha"],
                                verdict=verdict, provider=run["provider"], docs=docs, link=link)

    def _decorate_github(self, api: GitHubApi, run, b, cfg, verdict, concl, docs, link,
                         notes: List[str]) -> None:
        token = api.installation_token(b["installation_id"], b["repo"], GITHUB_DECORATE_PERMS)
        annotations, more, note = [], 0, ""
        if run["pr_number"] and cfg.get("annotations", True):
            try:
                changed, whole = api.changed_lines(token, b["repo"], run["pr_number"])
            except ProviderCall:
                changed, whole = None, False
            annotations, more = S.build_annotations(docs, changed)
            if changed is None:
                note = ("Annotations withheld: the pull request's changed lines could not be "
                        "read.")
            elif not whole:
                note = ("Annotations cover the first %d files of the pull request only."
                        % (MAX_PR_FILE_PAGES * 100))
            if more:
                note = (note + " " if note else "") + f"+{more} more annotations, see MonitorCloud."
        if note:
            notes.append(note)
        batches = S.annotation_batches(annotations)
        output = S.check_output(verdict=verdict, provider="github", docs=docs, link=link,
                                annotations_note=note)
        body = {"name": CHECK_NAME, "status": "completed", "conclusion": concl,
                "completed_at": _iso(self._now()), "external_id": run["run_id"],
                "output": {**output, "annotations": batches[0] if batches else []}}
        if link:
            body["details_url"] = link
        check = run.get("check_ref")
        if check:
            api.update_check(token, b["repo"], check, body)
        else:
            check = api.create_check(token, b["repo"], {**body, "head_sha": run["head_sha"]})
            self.store.update_run(run["run_id"], self._now(), check_ref=check or None)
        for batch in batches[1:]:
            api.update_check(token, b["repo"], check, {"output": {**output, "annotations": batch}})
        if run["pr_number"] and cfg.get("comment", True):
            ref = api.upsert_comment(token, b["repo"], run["pr_number"],
                                     self._comment(run, verdict, docs, link),
                                     self.store.latest_comment_ref(b["binding_id"], run["pr_number"]))
            self.store.update_run(run["run_id"], self._now(), comment_ref=ref or None)

    # ── the hourly / per-tick sweep ──
    def sweep(self) -> dict:
        """Close every run whose pipeline never reported within its timeout as TIMEOUT
        (never a pass), and drop ledger rows past the retention window."""
        now = self._now()
        timed = 0
        for run in self.store.open_runs_before(now - 5 * 60):
            b = self.store.binding(run["binding_id"])
            limit = int(json.loads(b["config_json"]).get("timeout_minutes", 60)) if b else 60
            if now - int(run["created_at"]) < limit * 60:
                continue
            block = getattr(self.svc, "scope_block", None)
            if callable(block) and block(run["account_id"]):
                continue      # nothing is written to a suspended workspace's pull request
            if self.store.close_run(run["run_id"], "timed_out", now, None):
                self._decorate(run["run_id"])
                timed += 1
        pruned = self.store.prune_deliveries(now - S.LEDGER_RETENTION_SECONDS)
        docs = self.store.prune_run_docs(now - S.LEDGER_RETENTION_SECONDS)
        return {"timed_out": timed, "pruned": pruned, "pruned_run_docs": docs}


_PERM_RANK = {"read": 1, "write": 2, "admin": 3}


def _perm_rank(v) -> int:
    return _PERM_RANK.get(str(v or ""), 0)


def _perm_at_least(have, need) -> bool:
    return _perm_rank(have) >= _perm_rank(need)


def _iso(epoch: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(epoch)))


def _payload_repo(provider: str, payload) -> Optional[str]:
    if not isinstance(payload, dict):
        return None
    if provider == "gitlab":
        r = (payload.get("project") or {}).get("path_with_namespace")
    else:
        r = (payload.get("repository") or {}).get("full_name")
    return str(r)[:200] if r else None
