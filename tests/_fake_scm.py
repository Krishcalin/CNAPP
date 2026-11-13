"""A fake GitHub / GitLab / Bitbucket Cloud API for the SCM integration's tests.

It stands in for ``cnapp_connectors.default_http_post`` (the egress seam the hub uses), so
every request the hub would send is recorded with its method, URL, headers and body, and
answered from the provider's documented shapes. It never opens a socket.

The GitHub side checks what it is sent the way GitHub would: the App JWT must verify
against the App's public key with ``iss`` = the App id, and an installation token must be
asked for with exactly the permissions and the one repository the operation needs.
"""
import base64
import itertools
import json
import re
import urllib.parse

from hub.cnapp_connectors import HttpResp

_KEY_CACHE = {}


def app_key_pem() -> str:
    """One 2048-bit RSA key per test session (generation is the slow part)."""
    if "pem" not in _KEY_CACHE:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        _KEY_CACHE["key"] = key
        _KEY_CACHE["pem"] = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode()
    return _KEY_CACHE["pem"]


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class FakeScm:
    def __init__(self, *, app_id="12345", installation="42", repo="acme/app",
                 gitlab_project="5", gitlab_path="grp/sub/app",
                 bb_uuid="{0b1f6471-1bf0-4dda-aec3-aaaa00000001}", bb_repo="acme/app",
                 pr_files=None, installation_permissions=None):
        self.app_id, self.installation, self.repo = app_id, installation, repo
        self.gitlab_project, self.gitlab_path = gitlab_project, gitlab_path
        self.bb_uuid, self.bb_repo = bb_uuid, bb_repo
        self.pr_files = pr_files if pr_files is not None else []
        self.installation_permissions = installation_permissions or {
            "actions": "write", "checks": "write", "pull_requests": "write", "metadata": "read"}
        self.calls = []
        self.fail = {}                     # (method, path-regex) -> status
        self.raise_on = set()              # path-regex -> raise an exception
        self.tokens = []                   # (installation, body) of every token request
        self.grant_override = None         # what GitHub "granted", when a test widens it
        self._ids = itertools.count(1000)
        self.comments = {}                 # comment id -> body (every provider)

    # ── the seam ──
    def __call__(self, url, *, headers, json_body=None, data=None, timeout=8.0, method="POST"):
        p = urllib.parse.urlsplit(url)
        assert p.scheme == "https", url
        body = json_body
        if data is not None:
            body = dict(urllib.parse.parse_qsl(data.decode()))
        self.calls.append({"method": method, "url": url, "host": p.hostname, "path": p.path,
                           "query": p.query, "headers": dict(headers), "body": body})
        for rx in self.raise_on:
            if re.search(rx, p.path):
                raise OSError("connection refused")
        for (m, rx), status in self.fail.items():
            if m == method and re.search(rx, p.path):
                return HttpResp(status, json.dumps({"message": f"fake {status} for {p.path}"}))
        if p.hostname in ("api.github.com", "ghe.example.com"):
            return self._github(method, p.path, p.query, headers, body)
        if p.hostname in ("gitlab.com", "gitlab.example.com"):
            return self._gitlab(method, p.path, headers, body)
        if p.hostname == "api.bitbucket.org":
            return self._bitbucket(method, p.path, headers, body)
        return HttpResp(404, "{}")

    def _new_id(self) -> int:
        return next(self._ids)

    # ── GitHub ──
    def verify_jwt(self, token: str) -> dict:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        head, payload, sig = token.split(".")
        _KEY_CACHE["key"].public_key().verify(_b64d(sig), f"{head}.{payload}".encode(),
                                              padding.PKCS1v15(), hashes.SHA256())
        assert json.loads(_b64d(head)) == {"alg": "RS256", "typ": "JWT"}
        claims = json.loads(_b64d(payload))
        assert claims["iss"] == self.app_id
        assert 0 < claims["exp"] - claims["iat"] <= 600
        return claims

    def _github(self, method, path, query, headers, body):
        auth = headers.get("Authorization", "")
        assert auth.startswith("Bearer ") and headers.get("User-Agent")
        token = auth[len("Bearer "):]
        if path == "/app" and method == "GET":
            self.verify_jwt(token)
            return HttpResp(200, json.dumps({"id": int(self.app_id), "slug": "overwatch-acme"}))
        m = re.fullmatch(r"/app/installations/([^/]+)/access_tokens", path)
        if m and method == "POST":
            self.verify_jwt(token)
            self.tokens.append((m.group(1), body))
            if m.group(1) != self.installation:
                return HttpResp(404, json.dumps({"message": "Not Found"}))
            tok = f"ghs_FAKEINSTALLATIONTOKEN{self._new_id()}xxxxxxxxxxxxxxxx"
            return HttpResp(201, json.dumps({
                "token": tok,
                # GitHub adds metadata: read to every installation token it mints
                "permissions": self.grant_override or {**body["permissions"], "metadata": "read"},
                "repositories": [{"name": n} for n in body["repositories"]]}))
        if token.startswith("ey"):                    # a JWT may not call repository APIs
            if re.fullmatch(r"/repos/[^/]+/[^/]+/installation", path):
                self.verify_jwt(token)
                return HttpResp(200, json.dumps({"id": int(self.installation),
                                                 "permissions": self.installation_permissions}))
            return HttpResp(401, json.dumps({"message": "a JWT cannot call this"}))
        assert token.startswith("ghs_FAKEINSTALLATIONTOKEN"), "repository calls use an installation token"
        if re.fullmatch(r"/repos/[^/]+/[^/]+/actions/workflows/[^/]+/dispatches", path):
            return HttpResp(204, "")
        if re.fullmatch(r"/repos/[^/]+/[^/]+/dispatches", path):
            return HttpResp(204, "")
        if re.fullmatch(r"/repos/[^/]+/[^/]+/check-runs", path) and method == "POST":
            return HttpResp(201, json.dumps({"id": self._new_id()}))
        if re.fullmatch(r"/repos/[^/]+/[^/]+/check-runs/\d+", path) and method == "PATCH":
            return HttpResp(200, "{}")
        m = re.fullmatch(r"/repos/[^/]+/[^/]+/pulls/(\d+)/files", path)
        if m and method == "GET":
            page = int(dict(urllib.parse.parse_qsl(query)).get("page", "1"))
            chunk = self.pr_files[(page - 1) * 100: page * 100]
            return HttpResp(200, json.dumps(chunk))
        if re.fullmatch(r"/repos/[^/]+/[^/]+/issues/\d+/comments", path) and method == "POST":
            cid = self._new_id()
            self.comments[str(cid)] = body["body"]
            return HttpResp(201, json.dumps({"id": cid}))
        m = re.fullmatch(r"/repos/[^/]+/[^/]+/issues/comments/(\d+)", path)
        if m and method == "PATCH":
            if m.group(1) not in self.comments:
                return HttpResp(404, json.dumps({"message": "Not Found"}))
            self.comments[m.group(1)] = body["body"]
            return HttpResp(200, "{}")
        return HttpResp(404, json.dumps({"message": "Not Found"}))

    # ── GitLab ──
    def _gitlab(self, method, path, headers, body):
        m = re.fullmatch(r"/api/v4/projects/([^/]+)/trigger/pipeline", path)
        if m and method == "POST":
            assert "PRIVATE-TOKEN" not in headers, "the trigger API takes the trigger token only"
            return HttpResp(201, json.dumps({"id": self._new_id(), "status": "created"}))
        assert headers.get("PRIVATE-TOKEN")
        if re.fullmatch(r"/api/v4/projects/[^/]+", path) and method == "GET":
            return HttpResp(200, json.dumps({
                "id": int(self.gitlab_project), "path_with_namespace": self.gitlab_path,
                "permissions": {"project_access": {"access_level": 30}}}))
        if re.fullmatch(r"/api/v4/projects/[^/]+/statuses/[0-9a-f]+", path) and method == "POST":
            return HttpResp(201, json.dumps({"id": self._new_id(), "status": body["state"]}))
        m = re.fullmatch(r"/api/v4/projects/[^/]+/merge_requests/\d+/notes(?:/(\d+))?", path)
        if m and method == "POST" and not m.group(1):
            nid = self._new_id()
            self.comments[str(nid)] = body["body"]
            return HttpResp(201, json.dumps({"id": nid}))
        if m and method == "PUT" and m.group(1):
            if m.group(1) not in self.comments:
                return HttpResp(404, json.dumps({"message": "404 Not found"}))
            self.comments[m.group(1)] = body["body"]
            return HttpResp(200, "{}")
        return HttpResp(404, json.dumps({"message": "404 Not found"}))

    # ── Bitbucket Cloud ──
    def _bitbucket(self, method, path, headers, body):
        assert headers.get("Authorization", "").startswith("Bearer ")
        base = r"/2\.0/repositories/[^/]+/[^/]+"
        if re.fullmatch(base, path) and method == "GET":
            return HttpResp(200, json.dumps({"uuid": self.bb_uuid, "full_name": self.bb_repo}))
        if re.fullmatch(base + "/pipelines", path) and method == "POST":
            return HttpResp(201, json.dumps({"uuid": "{p}", "build_number": self._new_id()}))
        if re.fullmatch(base + r"/commit/[0-9a-f]+/statuses/build", path) and method == "POST":
            return HttpResp(201, json.dumps({"key": body["key"], "state": body["state"]}))
        m = re.fullmatch(base + r"/pullrequests/\d+/comments(?:/(\d+))?", path)
        if m and method == "POST" and not m.group(1):
            cid = self._new_id()
            self.comments[str(cid)] = body["content"]["raw"]
            return HttpResp(201, json.dumps({"id": cid}))
        if m and method == "PUT" and m.group(1):
            if m.group(1) not in self.comments:
                return HttpResp(404, json.dumps({"error": {"message": "not found"}}))
            self.comments[m.group(1)] = body["content"]["raw"]
            return HttpResp(200, "{}")
        return HttpResp(404, json.dumps({"error": {"message": "not found"}}))

    # ── helpers for assertions ──
    def find(self, method, rx):
        return [c for c in self.calls if c["method"] == method and re.search(rx, c["path"])]

    def text(self) -> str:
        return json.dumps(self.calls, default=str)
