"""
SMOKE-TEST HUB LAUNCHER for deploy/cluster-runner/smoke.sh. NOT FOR PRODUCTION.

The in-cluster runner pushes to a hub with ``Authorization: Bearer <token>``. The hub issues
no token of its own (docs/DECISIONS.md, D26): in ``CNAPP_AUTH_MODE=idp`` the operator's
identity proxy, or their injected ``current_principal``, decides who a bearer token is.
This file is that injected dependency for one throwaway hub: three random tokens the smoke
script generates, each mapped to one role in the default workspace.

    MC_SMOKE_ADMIN_TOKEN    admin    connects the cluster (POST /connections/kubernetes)
    MC_SMOKE_INGEST_TOKEN   ingest   the runner's token
    MC_SMOKE_AUDITOR_TOKEN  auditor  reads back what the hub holds

Any other request is an empty Principal, which is deny-all, exactly as the shipped
``create_app_from_env`` behaves with nothing injected.

The hub's secret store is AWS Secrets Manager or nothing. A smoke hub has no AWS account, so
the cluster's reader token is kept in a 0600 file inside the throwaway container, behind the
same writer/reader seam the service already has. It is deleted with the container.

It refuses to start unless ``MC_SMOKE_HUB=1`` is set: copying this file onto a server is not
enough to arm it (the same second gate as deploy/local/local_server.py).
"""
from __future__ import annotations

import hmac
import json
import os
from typing import Optional

WORKSPACE = "ws-default"
_ROLES = (("MC_SMOKE_ADMIN_TOKEN", "admin"), ("MC_SMOKE_INGEST_TOKEN", "ingest"),
          ("MC_SMOKE_AUDITOR_TOKEN", "auditor"))
#: A token shorter than this is refused at start: the smoke script generates 64 hex characters.
MIN_TOKEN = 32
SECRET_SCHEME = "secretsmanager://"


def tokens_from_env(env=None) -> dict:
    """``{token: role}`` from the three variables. ValueError when one is missing, short or
    shared between two roles: a smoke hub with a guessable or ambiguous token proves nothing."""
    env = os.environ if env is None else env
    out = {}
    for var, role in _ROLES:
        tok = (env.get(var) or "").strip()
        if len(tok) < MIN_TOKEN:
            raise ValueError(f"{var} must hold a token of at least {MIN_TOKEN} characters")
        if tok in out:
            raise ValueError(f"{var} repeats another role's token")
        out[tok] = role
    return out


def role_of(authorization: Optional[str], tokens: dict) -> Optional[str]:
    """The role a request's ``Authorization`` header carries, or None. Every known token is
    compared in constant time; a missing header, another scheme or an unknown token is None."""
    scheme, _, presented = str(authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not presented.strip():
        return None
    found = None
    for tok, role in tokens.items():
        if hmac.compare_digest(tok.encode(), presented.strip().encode()):
            found = role
    return found


class FileSecrets:
    """The service's ``secret_writer`` / ``secret_reader`` seam over one 0600 JSON file."""

    def __init__(self, path: str):
        self.path = path

    def _load(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as fh:
                return json.load(fh)
        except FileNotFoundError:
            return {}

    def write(self, name: str, value: str) -> str:
        ref = f"{SECRET_SCHEME}mc-smoke/{name}"
        data = self._load()
        data[ref] = value
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        return ref

    def read(self, ref: str) -> str:
        return self._load()[ref]


def _armed() -> None:
    if os.environ.get("MC_SMOKE_HUB") != "1":
        raise RuntimeError(
            "deploy/cluster-runner/smoke_hub.py is a SMOKE-TEST launcher whose tokens come "
            "from environment variables. It refuses to start unless MC_SMOKE_HUB=1 is set. "
            "Production uses hub.cnapp_server:create_app.")


def build_service():
    """The hub's own service (``cnapp_server.build_service``, the database in
    ``CNAPP_DB_URL``) with the file-backed secret seam in place of Secrets Manager."""
    _armed()
    from hub import cnapp_server
    secrets = FileSecrets(os.environ.get("MC_SMOKE_SECRETS_FILE", "/tmp/mc-smoke-secrets.json"))
    svc = cnapp_server.build_service()
    svc.secret_writer, svc.secret_reader = secrets.write, secrets.read
    return svc


def drain() -> int:
    """Run the scans queued in this hub's database once, as the worker would
    (``cnapp_worker.drain_once``), and print each job's status. Exit 0 only when at least
    one job ran and every one finished ``done``."""
    from hub import cnapp_worker
    ran = cnapp_worker.drain_once(build_service())
    for job in ran:
        print(json.dumps({k: job.get(k) for k in ("job_id", "scope_uid", "status", "error")}))
    return 0 if ran and all(j.get("status") == "done" for j in ran) else 1


def create_app():
    """Factory for ``uvicorn smoke_hub:create_app --factory``."""
    _armed()
    from fastapi import Header

    from hub import cnapp_server
    from hub.cnapp_api import Principal

    tokens = tokens_from_env()
    svc = build_service()

    def current_principal(authorization: Optional[str] = Header(default=None)):
        role = role_of(authorization, tokens)
        if role is None:
            return Principal()
        return Principal(subject=f"mc-smoke-{role}", memberships={WORKSPACE: role})

    return cnapp_server.create_app_from_env(service=svc, current_principal=current_principal)


if __name__ == "__main__":                            # pragma: no cover - the smoke script
    raise SystemExit(drain())
