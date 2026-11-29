#!/usr/bin/env python3
"""cnapp_body_limit.py — a cap on every request body, applied before authentication
(adversarial review 2026-11-22, I-6).

WHY A MIDDLEWARE
----------------
FastAPI reads and parses a route's JSON body BEFORE it resolves the route's
dependencies, and the role gates are dependencies. So without a cap an unauthenticated
caller could make the hub buffer and parse a body of any size on any route that takes
one. The cap therefore sits outside the framework, as an ASGI middleware:

* a request that DECLARES a body over the route's limit (``Content-Length``) is refused
  with 413 before one byte of it is read;
* a body with no declared length (``Transfer-Encoding: chunked``), or one that runs past
  what it declared, is counted as it arrives and refused with 413 at the limit. No more
  than the limit is ever handed to the application.

Only the REQUEST is counted. Responses (report downloads, exports) pass through
untouched, so a streaming response is not affected.

THE LIMITS
----------
``DEFAULT_MAX_BYTES`` covers every route not named below: sign-in, configuration, a
query. A route that takes a document or a feed batch is named in ``ROUTE_LIMITS`` with
the bound that already exists for what it carries:

* ``UPLOAD_MAX_BYTES`` is the largest document the hub's own command line will read and
  post (``engine/cnapp_ctl.MAX_INPUT_BYTES``): SARIF, SBOM and API documents, repository
  files, and the batches forwarders, sensors and the in-cluster runner push.
* the DAST import, the outward-view import, a build attestation and an SCM webhook each
  have a byte bound of their own in the code that parses them; the route's limit is
  derived from that bound, with room for JSON string escaping where the bound is on the
  decoded text.

``tests/test_review_2026_11_22_open.py`` holds that every entry names a real route, and
that every constant here equals the bound it is taken from.
"""
from __future__ import annotations

import json
import re
from typing import Callable, Dict, List, Optional, Pattern, Tuple

MIB = 1024 * 1024

#: Every route not named in ``ROUTE_LIMITS``.
DEFAULT_MAX_BYTES = 1 * MIB
#: A document or a feed batch: ``engine/cnapp_ctl.MAX_INPUT_BYTES``.
UPLOAD_MAX_BYTES = 64 * MIB
#: ``PlatformService.DAST_MAX_BYTES``: the largest DAST report accepted.
DAST_MAX_BYTES = 20 * MIB
#: ``engine/cnapp_outside_in.MAX_BYTES`` is 10 MiB of decoded text, which arrives as a
#: JSON string: a quote, a backslash or a newline is two bytes on the wire, so twice.
OUTSIDE_IN_MAX_BYTES = 2 * 10 * MIB
#: ``engine/cnapp_attest.MAX_PAYLOAD_BYTES`` is 2 MiB of payload, base64 in the envelope
#: (4/3), beside its signatures: twice.
ATTESTATION_MAX_BYTES = 2 * 2 * MIB
#: ``engine/cnapp_scm.MAX_BODY_BYTES``: the route reads its own raw body to that bound.
SCM_WEBHOOK_MAX_BYTES = 2 * MIB

#: (method, route path as the API declares it) -> the largest body, in bytes.
ROUTE_LIMITS: Dict[Tuple[str, str], int] = {
    # documents
    ("POST", "/accounts/{account_id}/ingest"): UPLOAD_MAX_BYTES,
    ("POST", "/accounts/{account_id}/ingest/gate"): UPLOAD_MAX_BYTES,
    ("POST", "/accounts/{account_id}/iac-source"): UPLOAD_MAX_BYTES,
    ("POST", "/accounts/{account_id}/attestations"): ATTESTATION_MAX_BYTES,
    ("POST", "/accounts/{account_id}/outside-in"): OUTSIDE_IN_MAX_BYTES,
    ("POST", "/scopes/{scope_uid}/dast"): DAST_MAX_BYTES,
    ("POST", "/scm/{provider}/webhook"): SCM_WEBHOOK_MAX_BYTES,
    # feed batches pushed by forwarders, sensors and the in-cluster runner
    ("POST", "/accounts/{account_id}/detections"): UPLOAD_MAX_BYTES,
    ("POST", "/accounts/{account_id}/edr/ingest"): UPLOAD_MAX_BYTES,
    ("POST", "/accounts/{account_id}/sensor/telemetry"): UPLOAD_MAX_BYTES,
    ("POST", "/accounts/{account_id}/malware/ingest"): UPLOAD_MAX_BYTES,
    ("POST", "/accounts/{account_id}/behavior/ingest"): UPLOAD_MAX_BYTES,
    ("POST", "/accounts/{account_id}/dspm/content"): UPLOAD_MAX_BYTES,
    ("POST", "/accounts/{account_id}/ai-detections/ingest"): UPLOAD_MAX_BYTES,
    ("POST", "/scopes/{scope_uid}/detections"): UPLOAD_MAX_BYTES,
    ("POST", "/scopes/{scope_uid}/k8s-audit"): UPLOAD_MAX_BYTES,
    ("POST", "/scopes/{scope_uid}/cloud-audit"): UPLOAD_MAX_BYTES,
    ("POST", "/scopes/{scope_uid}/netlog"): UPLOAD_MAX_BYTES,
    ("POST", "/scopes/{scope_uid}/k8s-runner"): UPLOAD_MAX_BYTES,
    ("POST", "/clusters/{cluster}/admission/review"): UPLOAD_MAX_BYTES,
}

_PARAM = re.compile(r"\{[^{}/]+\}")


def _compile(template: str) -> Pattern[str]:
    parts = _PARAM.split(template)
    return re.compile("[^/]+".join(re.escape(p) for p in parts) + "/?$")


def limit_resolver(route_limits: Optional[Dict[Tuple[str, str], int]] = None, *,
                   default: int = DEFAULT_MAX_BYTES) -> Callable[[str, str], int]:
    """``(method, path) -> limit`` over ``route_limits`` (``ROUTE_LIMITS`` when None).
    A path that matches no entry gets ``default``; one that matches several gets the
    smallest, so an entry can never widen another."""
    table = ROUTE_LIMITS if route_limits is None else route_limits
    compiled: List[Tuple[str, Pattern[str], int]] = [
        (method.upper(), _compile(path), int(limit)) for (method, path), limit in table.items()]

    def limit_for(method: str, path: str) -> int:
        hits = [limit for m, rx, limit in compiled if m == method and rx.match(path)]
        return min(hits) if hits else default
    return limit_for


def _route_path(scope) -> str:
    """The path as the application's routes see it: a mounted app (``/api``) has its
    mount point in ``root_path``, and newer Starlette leaves it on ``path`` too."""
    path = scope.get("path") or ""
    root = scope.get("root_path") or ""
    if root and path.startswith(root + "/"):
        return path[len(root):]
    return path


class BodyLimitMiddleware:
    """Refuse a request body over its route's limit with 413, before it is buffered."""

    def __init__(self, app, *, limit_for: Optional[Callable[[str, str], int]] = None):
        self.app = app
        self.limit_for = limit_for or limit_resolver()

    @staticmethod
    async def _refuse(send, limit: int) -> None:
        body = json.dumps({"detail": f"the request body is too large. This route accepts "
                                     f"at most {limit} bytes"}).encode("utf-8")
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode("ascii")),
                                # the rest of the body is never read, so the connection
                                # cannot be used for another request
                                (b"connection", b"close")]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        limit = self.limit_for(str(scope.get("method") or "").upper(), _route_path(scope))
        declared = None
        for name, value in scope.get("headers") or ():
            if name.lower() == b"content-length":
                declared = value.decode("latin-1").strip()
        if declared is not None and declared.isdigit() and int(declared) > limit:
            await self._refuse(send, limit)
            return

        state = {"read": 0, "over": False, "started": False}

        async def counted_receive():
            if state["over"]:
                return {"type": "http.disconnect"}
            message = await receive()
            if message.get("type") == "http.request":
                state["read"] += len(message.get("body") or b"")
                if state["read"] > limit:
                    # Stop here. The application is told the client went away, so it
                    # reads no further, and whatever it answers is replaced below.
                    state["over"] = True
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message):
            if state["over"] and not state["started"]:
                return                               # the application's answer is dropped
            if message.get("type") == "http.response.start":
                state["started"] = True
            await send(message)

        try:
            await self.app(scope, counted_receive, guarded_send)
        except Exception:                            # noqa: BLE001
            if not (state["over"] and not state["started"]):
                raise
        if state["over"] and not state["started"]:
            await self._refuse(send, limit)
