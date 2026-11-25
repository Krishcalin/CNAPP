#!/usr/bin/env python3
"""cnapp_scan_runner.py — the overwatch-scan orchestrator (AccuKnox parity P1.1 / P1.4).

The Plane B scan runner: a process the CUSTOMER runs (the ``overwatch-scan`` image in CI,
or as a scheduled job) over source and images they already hold. It runs pinned
open-source engines, normalises what they report, and posts each document ONCE, inbound,
to the operator's own MonitorCloud hub at ``/api/accounts/{id}/ingest`` on the ``ingest``
RBAC tier. The hub gains no egress and imports nothing from here.

ENGINES (docs/SCAN_RUNNER_LICENSES.md records each licence and the rules each runs)
-------------------------------------------------------------------------------
repository (``--target DIR``)
  opengrep            SAST, MonitorCloud-authored rules only            -> SARIF  (SAST lane)
  gitleaks            secrets, gitleaks' default rules, ``--redact``  -> SARIF  (SAST lane)
  overwatch-secrets   MonitorCloud's own secret rules: Kubernetes Secret
                      and ConfigMap manifests, workload and compose env,
                      Terraform, CloudFormation, Helm values, Dockerfile
                      ENV/ARG (in-process, stdlib + PyYAML)           -> SARIF  (SAST lane)
  trivy-config        IaC misconfiguration                            -> SARIF  (SAST lane)
  checkov             IaC misconfiguration breadth                    -> SARIF  (SAST lane)
  pipeline-audit      engine/cnapp_pipeline_audit.py (P1.7)           -> SARIF  (SAST lane)
  trivy-fs            dependency CVEs                                 -> CycloneDX (CVE lane)
  syft                SBOM                                            -> CycloneDX (inventory lane)
image (``--image REF`` or ``--image-archive TAR``)
  trivy-image         image CVEs                                      -> CycloneDX (CVE lane)
  trivy-image-secrets secrets in the image's files (Trivy masks them) -> SARIF  (SAST lane)
  syft-image          image SBOM                                      -> CycloneDX (inventory lane)
models (``--models DIR``: a model or artefact directory, or the source tree again)
  model-scan          engine/cnapp_modelscan.py (P5.3): pickle, PyTorch,
                      Keras, SavedModel, ONNX, safetensors, GGUF, NumPy
                      and their archives, read statically, never loaded -> SARIF  (SAST lane)

HONESTY RULES
-------------
* An engine that is missing, exits with an error, times out, or writes output that does
  not parse is a COVERAGE GAP: a SARIF document for that tool with
  ``executionSuccessful: false`` and a notification naming the engine and the reason is
  posted in its place. It is never a clean result.
* The exit code follows D5: 0 every engine completed and every document was delivered
  with nothing at or above ``--fail-on``; 1 a finding at or above ``--fail-on``; 2 the run
  is INCOMPLETE (an engine gap, an undelivered document, or a configuration error).
  Incomplete is never a pass.

SECRETS NEVER REACH THE HUB
---------------------------
Detection only: no secret is ever verified against its service (an active call; D20).
Gitleaks runs with ``--redact``, so its report holds ``REDACTED`` in place of every value.
The runner re-reads the matched span from the file it already holds, only to derive what
it keeps: a PREVIEW (at most a fifth of the value, never more than four characters at
either end), the LENGTH, the Shannon ENTROPY, and an HMAC-SHA256 under an operator salt
for dedup. Secret documents are built field by field from those, never copied from an
engine's output. Every other SARIF document loses its snippets and engine fingerprints,
and before anything is written or posted every document is swept for every value the run
recovered; an occurrence is replaced, and a document that still holds one is withheld.

NETWORK
-------
Exactly two primitives, each confined to one function and pinned by Section H of
tests/test_zero_telemetry.py: ``subprocess`` in :func:`_default_exec` (the engines, argv
lists, never a shell, the hub token and salt removed from their environment) and
``urllib.request``/``ssl`` in :func:`_default_post` (the hub: HTTPS only, TLS verified,
no redirect followed, the bearer token in a header and nowhere else). The engines' own
egress (Trivy's vulnerability database, a registry pull for ``--image``) is the tool's,
documented in NETWORK.md and removed by ``--offline`` / ``--image-archive``.

Standalone on purpose, like the pipeline auditor: stdlib only (PyYAML imported lazily
for Kubernetes and CloudFormation manifests) and no ``engine.`` import, because the image
runs this one file by path.

CLI::

    python3 cnapp_scan_runner.py --target DIR [--image REF | --image-archive TAR]
        [--hub-url URL --account-id ID [--workspace-id W] [--target-resource ARN]
         [--hub-ca-file PEM] [--token-file F]]           # else env OW_TOKEN
        [--repo-uri URL [--commit SHA] [--ref BRANCH]]   # P1.8: the code --target is
        [--models DIR] [--out DIR] [--fail-on SEV] [--engines a,b] [--skip-engines a,b]
        [--offline[=BOOL]] [--trivy-db-repository REPO] [--trivy-cache-dir DIR]
        [--engine-timeout S] [--secret-salt-file F]      # else env OW_SECRET_SALT

THE CI CONTRACT (deploy/ci/, AccuKnox parity P1.2)
--------------------------------------------------
Every setting a CI wrapper passes has an ``OW_*`` environment equivalent (the README's
table), so a platform that can only set environment variables (a Bitbucket Pipe runs the
image's entrypoint with no arguments) configures the same run as one that passes flags.
An empty value means "not set", so a template can pass every setting unconditionally. A
value the runner cannot read (``OW_FAIL_ON=hihg``, ``OW_OFFLINE=maybe``) is a
configuration error, exit 2, never a silent default: an unreadable gate is not "no gate".
Engines run in the runner's private work directory, never in the caller's: a CI job's
working directory is the checkout, and Trivy and Syft read their configuration
(``trivy.yaml``, ``.trivyignore``, ``.syft.yaml``) from the working directory, which would
let the repository being scanned switch its own findings off.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import json
import math
import os
import re
import secrets as _secrets
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

RUNNER_NAME = "overwatch-scan"
RUNNER_VERSION = "1.2.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
_LEVEL_BAND = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "LOW"}
_SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0"}

DEFAULT_ENGINE_TIMEOUT = 900
MAX_RESPONSE_BYTES = 64 * 1024
MAX_FILES = 20000
MAX_FILE_BYTES = 1_000_000
MAX_MESSAGE = 1000
MAX_NOTIFICATIONS = 50
_SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".terraform",
              ".tox", ".mypy_cache", ".pytest_cache"}
#: Environment variables an engine must never see. The hub token is the obvious one; the
#: salt is the other, because with it a hash of a short secret can be brute-forced.
_PRIVATE_ENV = ("OW_TOKEN", "OW_SECRET_SALT")

EXIT_OK, EXIT_FINDINGS, EXIT_INCOMPLETE = 0, 1, 2


# ═══════════════════════════════════════════════════════════════════════════════
#  Secret material: what the runner may keep, and how it proves it kept nothing else
# ═══════════════════════════════════════════════════════════════════════════════
def gitleaks_entropy(value: str) -> float:
    """Shannon entropy exactly as gitleaks computes it (character counts over the BYTE
    length), so a recovered value can be checked against the entropy gitleaks reported."""
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    inv = 1.0 / len(value.encode("utf-8"))
    return -sum((c * inv) * math.log2(c * inv) for c in counts.values())


def secret_preview(value: str) -> str:
    """At most a fifth of the value, and never more than four characters at either end.
    The side-scan's first4…last4 form, made safe for short values: a 12-character password
    shows one character at each end, a value under ten characters shows nothing at all."""
    k = min(4, len(value) // 10)
    return f"{value[:k]}…{value[-k:]}" if k else "…"


def secret_fingerprint(value: str, salt: bytes) -> str:
    """HMAC-SHA256 under the operator's salt: equal values dedup across files, tools and
    (with a stable salt) runs, while the hub, which never sees the salt, cannot test a
    guess against it."""
    return "hmac-sha256:" + hmac.new(salt, value.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


class KnownSecrets:
    """The raw values this run recovered, held only so every outgoing document can be
    swept for them. Never serialised: ``repr`` shows a count, and nothing iterates it
    outside :meth:`scrub` and :meth:`found_in`."""

    MIN_LEN = 6                         # shorter values collide with ordinary text

    def __init__(self) -> None:
        self._values: set = set()

    def add(self, value: Optional[str]) -> None:
        if value and len(value) >= self.MIN_LEN:
            self._values.add(value)

    def __len__(self) -> int:
        return len(self._values)

    def __repr__(self) -> str:
        return f"<KnownSecrets n={len(self._values)}>"

    def found_in(self, text: str) -> bool:
        return any(v in text for v in self._values)

    def scrub(self, obj):
        """A deep copy of ``obj`` with every known value replaced, and how many were."""
        hits = [0]
        ordered = sorted(self._values, key=len, reverse=True)

        def walk(o):
            if isinstance(o, str):
                for v in ordered:
                    if v in o:
                        hits[0] += o.count(v)
                        o = o.replace(v, "[redacted]")
                return o
            if isinstance(o, list):
                return [walk(x) for x in o]
            if isinstance(o, dict):
                return {walk(k): walk(x) for k, x in o.items()}
            return o
        return walk(obj), hits[0]


@dataclass
class SecretHit:
    """One detected secret, reduced to what may leave the runner."""
    rule_id: str
    title: str
    severity: str
    path: str
    start_line: int
    end_line: int
    preview: str
    length: Optional[int]
    entropy: Optional[float]
    fingerprint: str
    recovered: bool
    layer: str = ""


# ═══════════════════════════════════════════════════════════════════════════════
#  Paths
# ═══════════════════════════════════════════════════════════════════════════════
def rel_uri(uri: str, root: Optional[str]) -> str:
    """An engine's file reference as a path relative to the scanned root, so the same
    finding keys the same way whatever the mount point (``/src``, a CI workspace).
    Engines disagree: Opengrep and gitleaks write absolute paths, Trivy writes paths
    relative to the target, Checkov relative to the filesystem root. A relative path is
    taken as target-relative when that file exists, else as root-relative."""
    import posixpath                                   # noqa: PLC0415 - local use only
    u = str(uri or "")
    if u.startswith("file://"):
        u = urllib.parse.unquote(u[len("file://"):])
    u = u.replace("\\", "/")
    if root:
        r = os.path.abspath(root).replace("\\", "/").rstrip("/") or "/"
        if u.startswith("/"):
            cand = u
        elif os.path.exists(os.path.join(root, u)):
            cand = None
        else:
            cand = "/" + u
        if cand is not None:
            c = posixpath.normpath(cand)
            if c == r:
                return "."
            if c.startswith(r.rstrip("/") + "/"):
                return c[len(r.rstrip("/")) + 1:]
    return u[2:] if u.startswith("./") else u


def _inside(root: str, path: str) -> bool:
    try:
        return os.path.commonpath([os.path.abspath(root), os.path.abspath(path)]) == \
            os.path.abspath(root)
    except ValueError:
        return False


def _read_lines(root: str, rel: str) -> Optional[List[str]]:
    full = os.path.normpath(os.path.join(root, rel))
    if not _inside(root, full):
        return None                                   # never read outside the target
    try:
        if os.path.getsize(full) > MAX_FILE_BYTES * 10:
            return None
        with open(full, encoding="utf-8", errors="replace", newline="") as fh:
            return [ln.rstrip("\r") for ln in fh.read().split("\n")]
    except OSError:
        return None


# ═══════════════════════════════════════════════════════════════════════════════
#  Gitleaks (--redact) → recovered preview + salted hash → secret SARIF
# ═══════════════════════════════════════════════════════════════════════════════
_REDACTED = "REDACTED"


def _entropy_matches(value: str, entropy: Optional[float]) -> bool:
    return entropy is not None and abs(gitleaks_entropy(value) - float(entropy)) < 1e-4


def recover_redacted_secret(lines: List[str], start_line: int, end_line: int,
                            start_col: int, end_col: int, match: str,
                            entropy: Optional[float]) -> Optional[str]:
    """The value gitleaks redacted, re-read from the file, or None.

    A candidate is accepted only when BOTH hold: put back into the match it reproduces the
    redacted match gitleaks reported exactly, and its Shannon entropy equals the entropy
    gitleaks reported for the value. Candidates come from the reported columns (gitleaks
    counts a column from 1 on the first line of a file and from 2 on every later line,
    so both are tried) and from the text around the ``REDACTED`` placeholder. A value that
    cannot be recovered this way is reported without a preview, never guessed."""
    if (_REDACTED not in (match or "") or start_line < 1 or end_line < start_line
            or end_line > len(lines)):
        return None
    parts = match.split(_REDACTED)
    head, tail = parts[0], parts[-1]

    def from_match(orig: str) -> Optional[str]:
        """``orig`` is the ORIGINAL text of the whole match; the value is what gitleaks
        replaced. With one placeholder it sits between the literal head and tail; with
        several (the value occurs more than once) it ends where the next literal begins."""
        if len(orig) <= len(head) + len(tail) or not orig.startswith(head) \
                or not orig.endswith(tail):
            return None
        if len(parts) == 2:
            cand = orig[len(head):len(orig) - len(tail)]
        else:
            rest = orig[len(head):]
            cut = rest.find(parts[1]) if parts[1] else -1
            if cut <= 0:
                return None
            cand = rest[:cut]
        return cand if cand and orig.replace(cand, _REDACTED) == match else None

    cands: List[str] = []
    if start_line == end_line:
        line = lines[start_line - 1]
        width = end_col - start_col + 1
        # gitleaks 8.x counts from 1 on a file's first line and from 2 on every later one;
        # the convention for this line goes first, the other is the fallback.
        order = (start_col - 1, start_col - 2) if start_line == 1 else \
            (start_col - 2, start_col - 1)
        for s0 in order:
            if s0 >= 0 and width > 0 and s0 + width <= len(line):
                c = from_match(line[s0:s0 + width])
                if c:
                    cands.append(c)
    region = "\n".join(lines[start_line - 1:end_line])
    if head:
        pos = region.find(head)
        while pos >= 0:
            rest = region[pos + len(head):]
            if parts[1]:
                cut = rest.find(parts[1])
                if cut > 0:
                    cands.append(rest[:cut])
            else:
                eol = rest.split("\n", 1)[0]
                cands.append(eol)
                tok = re.match(r"[^\s\"'`,;]+", eol)
                if tok:
                    cands.append(tok.group(0))
            pos = region.find(head, pos + 1)
    for c in cands:
        if not c or ("\n" in c and start_line == end_line):
            continue
        # A shift by one character can keep the entropy (one unique character out, another
        # in), so an unanchored value (the whole match was the secret) must not begin or
        # end with a quote or space: no gitleaks rule captures those.
        if not head and not tail and (c[0] in _EDGE or c[-1] in _EDGE):
            continue
        if _entropy_matches(c, entropy):
            return c
    return None


_EDGE = set(" \t\"'`=:,;")


#: Gitleaks reports no severity. Cloud-provider keys, source-host tokens, payment keys and
#: private keys are CRITICAL; the generic rule (a high-entropy value next to a key-ish
#: word) is MEDIUM because it is the one most often wrong; every other rule is HIGH.
_CRITICAL_SECRET_HINTS = ("private-key", "aws", "gcp", "azure", "github", "gitlab",
                          "stripe", "slack", "npm", "pypi", "digitalocean", "heroku")


def gitleaks_severity(rule_id: str) -> str:
    r = (rule_id or "").lower()
    if r.startswith("generic"):
        return "MEDIUM"
    return "CRITICAL" if any(h in r for h in _CRITICAL_SECRET_HINTS) else "HIGH"


def normalise_gitleaks(report, *, root: str, salt: bytes, known: KnownSecrets,
                       read_lines: Callable[[str, str], Optional[List[str]]] = _read_lines
                       ) -> Tuple[List[SecretHit], List[str]]:
    """Gitleaks' JSON report (run with ``--redact``) → secret hits. Reads ONLY the fields
    named here: rule, description, file, lines, columns, the redacted match, entropy.
    Never ``Fragment``, ``Commit``, ``Author``, ``Email`` or ``Message``."""
    hits: List[SecretHit] = []
    notes: List[str] = []
    if not isinstance(report, list):
        raise ValueError("gitleaks report is not a JSON list")
    cache: Dict[str, Optional[List[str]]] = {}
    for f in report:
        if not isinstance(f, dict):
            notes.append("gitleaks: skipped a malformed finding")
            continue
        rule = str(f.get("RuleID") or "gitleaks")
        path = rel_uri(str(f.get("File") or ""), root)
        sl, el = int(f.get("StartLine") or 0), int(f.get("EndLine") or 0)
        sc, ec = int(f.get("StartColumn") or 0), int(f.get("EndColumn") or 0)
        entropy = f.get("Entropy")
        secret = str(f.get("Secret") or "")
        value: Optional[str] = None
        if secret and secret != _REDACTED and not secret.endswith("..."):
            value = secret                          # --redact did not apply: still never posted
            notes.append(f"gitleaks: {rule} in {path} was NOT redacted by gitleaks; "
                         "the runner withheld the value itself")
        else:
            if path not in cache:
                cache[path] = read_lines(root, path)
            lines = cache[path]
            if lines is not None:
                value = recover_redacted_secret(lines, sl, el, sc, ec,
                                                str(f.get("Match") or ""), entropy)
        known.add(value)
        if value:
            fp = secret_fingerprint(value, salt)
            prev, length, ent = secret_preview(value), len(value), round(gitleaks_entropy(value), 2)
        else:
            fp = secret_fingerprint(f"location:{rule}:{path}:{sl}", salt)
            prev, length = "", None
            ent = round(float(entropy), 2) if isinstance(entropy, (int, float)) else None
        hits.append(SecretHit(
            rule_id=rule, title=str(f.get("Description") or rule)[:300],
            severity=gitleaks_severity(rule), path=path, start_line=sl or 1,
            end_line=el or sl or 1, preview=prev, length=length, entropy=ent,
            fingerprint=fp, recovered=bool(value)))
    return hits, notes


# ═══════════════════════════════════════════════════════════════════════════════
#  Trivy image secrets (JSON; Trivy masks the value itself) → secret hits
# ═══════════════════════════════════════════════════════════════════════════════
def normalise_trivy_secrets(report, *, salt: bytes, image: str) -> List[SecretHit]:
    """Trivy's JSON ``Results[].Secrets[]``. Trivy replaces the value with asterisks in
    ``Match`` and ``Code``; neither is read. The run never holds these values, so the
    fingerprint is salted over the location and the preview is empty."""
    if not isinstance(report, dict):
        raise ValueError("trivy report is not a JSON object")
    hits: List[SecretHit] = []
    for res in report.get("Results") or []:
        if not isinstance(res, dict):
            continue
        target = str(res.get("Target") or "")
        for s in res.get("Secrets") or []:
            if not isinstance(s, dict):
                continue
            rule = str(s.get("RuleID") or "trivy-secret")
            sev = str(s.get("Severity") or "HIGH").upper()
            sev = sev if sev in _SEV_RANK else "HIGH"
            sl = int(s.get("StartLine") or 1)
            layer = str(((s.get("Layer") or {}).get("DiffID")) or "")
            masked = re.findall(r"\*{4,}", str(s.get("Match") or ""))
            hits.append(SecretHit(
                rule_id=rule, title=str(s.get("Title") or rule)[:300], severity=sev,
                path=target.lstrip("/"), start_line=sl, end_line=int(s.get("EndLine") or sl),
                preview="", length=(max(len(m) for m in masked) if masked else None),
                entropy=None,
                fingerprint=secret_fingerprint(f"image:{image}:{layer}:{target}:{rule}:{sl}", salt),
                recovered=False, layer=layer))
    return hits


# ═══════════════════════════════════════════════════════════════════════════════
#  overwatch-secrets: MonitorCloud's own rules for manifests, IaC and Dockerfiles
# ═══════════════════════════════════════════════════════════════════════════════
OW_SECRET_RULES: Dict[str, dict] = {
    "OW-SEC-01": dict(severity="HIGH", cwe="CWE-312",
                      name="Kubernetes Secret manifest committed with its data",
                      help="A Secret's data is base64, which is an encoding, not encryption: "
                           "anyone who can read the repository can read the credential, "
                           "in every clone and in the history.",
                      fix="Rotate the credential. Commit a SealedSecret, an External Secrets "
                          "reference or a SOPS-encrypted file instead, and purge the history."),
    "OW-SEC-02": dict(severity="HIGH", cwe="CWE-312",
                      name="Credential stored in a ConfigMap",
                      help="ConfigMaps are not encrypted at rest and are readable by every "
                           "subject allowed to get configmaps in the namespace, a far wider "
                           "set than the one allowed to read Secrets.",
                      fix="Rotate the credential and move it to a Secret (or an external "
                          "secret store) referenced with secretKeyRef."),
    "OW-SEC-03": dict(severity="HIGH", cwe="CWE-798",
                      name="Credential assigned as a literal in Terraform",
                      help="The value is in the repository and, once applied, in every "
                           "plan, state file and CI log that prints the attribute.",
                      fix="Rotate it. Read it from a secret store (aws_secretsmanager_secret_"
                          "version, a Vault data source) or pass it as a sensitive variable "
                          "with no default."),
    "OW-SEC-04": dict(severity="HIGH", cwe="CWE-798",
                      name="Credential assigned as a literal in CloudFormation",
                      help="A literal password, or a NoEcho parameter's Default, ships in the "
                           "template: NoEcho masks the value in the console, not in the "
                           "file it came from.",
                      fix="Rotate it and use a dynamic reference ({{resolve:secretsmanager:"
                          "...}}) or ManageMasterUserPassword."),
    "OW-SEC-05": dict(severity="HIGH", cwe="CWE-798",
                      name="Credential baked into an image by Dockerfile ENV or ARG",
                      help="ENV values persist in the image configuration and ARG values in "
                           "its build history: anyone who can pull the image can read them.",
                      fix="Rotate it and pass it at run time, or use a BuildKit secret mount "
                          "(RUN --mount=type=secret) at build time."),
    "OW-SEC-06": dict(severity="HIGH", cwe="CWE-798",
                      name="Credential assigned as a literal in Helm values",
                      help="Chart values are rendered into the release, stored by Helm in the "
                           "cluster, and copied into every fork of the chart.",
                      fix="Rotate it and reference an existing Secret (existingSecret) or an "
                          "external secret store from the chart."),
    "OW-SEC-07": dict(severity="HIGH", cwe="CWE-798",
                      name="Credential set as a literal container environment value",
                      help="A literal env value in a workload or compose file is visible to "
                           "anyone who can read the manifest, describe the pod or inspect "
                           "the container.",
                      fix="Rotate it and use valueFrom.secretKeyRef (Kubernetes) or secrets: "
                          "(compose) instead of a literal value."),
}

_SECRETISH = re.compile(r"(passw(or)?d|passwd|passphrase|secret|token|api[_-]?key|apikey|"
                        r"private[_-]?key|access[_-]?key|client[_-]?secret|credential|"
                        r"auth[_-]?key|conn(ection)?[_-]?str(ing)?|signing[_-]?key)", re.I)
#: A key that names something ABOUT a secret rather than the secret: where it lives, how
#: long it lives, what it is called. ``access_key_id`` is an identifier, not the secret.
_NOT_SECRET_SUFFIX = ("name", "ref", "file", "path", "arn", "id", "url", "uri", "length",
                      "ttl", "policy", "enabled", "version", "type", "mode", "kind", "keyid",
                      "expiry", "expiration", "rotation", "generator", "selector", "header",
                      "endpoint", "provider", "secretref", "keyref", "_env", "length")
_PLACEHOLDER = re.compile(
    r"^(|changeme|change[_-]?me|change[_-]?it|password|passw0rd|secret|token|example|"
    r"dummy|test|testing|none|null|nil|todo|tbd|fixme|redacted|xxx+|\*+|\.\.\.+|"
    r"<[^>]*>|\$\{[^}]*\}|\{\{.*\}\}|\$\([^)]*\)|%\([^)]*\)s|\$[A-Za-z_][A-Za-z0-9_]*|"
    r"replace[_-]?me.*|your[_-].*|my[_-]?(password|secret|token).*|sample.*|"
    r"(\w+_)?placeholder.*)$", re.I)
_REFERENCE_PREFIXES = ("!", "{{resolve:", "arn:", "var.", "local.", "data.", "module.",
                       "${", "ref+", "vault:", "secretsmanager:", "ssm:", "awskms:",
                       "azurekeyvault:", "gcpsecrets:", "file:", "env:", "%{")


def secretish_key(key: str) -> bool:
    k = (key or "").strip().strip("\"'").lower()
    if not _SECRETISH.search(k):
        return False
    return not k.replace("-", "_").endswith(_NOT_SECRET_SUFFIX)


def literal_credential(value, *, min_len: int = 8, min_entropy: float = 3.0) -> bool:
    """A value that is a credential written into the file: a string, not a placeholder,
    not a reference to somewhere else, long and varied enough to be a real one."""
    if not isinstance(value, str):
        return False
    v = value.strip().strip("\"'")
    if _PLACEHOLDER.match(v) or v.startswith(_REFERENCE_PREFIXES) or "${" in v or "{{" in v:
        return False
    return len(v) >= min_len and gitleaks_entropy(v) >= min_entropy


class YamlUnavailable(RuntimeError):
    pass


def _yaml():
    try:
        import yaml                                    # noqa: PLC0415 - optional dependency
        return yaml
    except ImportError as e:                           # pragma: no cover - env dependent
        raise YamlUnavailable("PyYAML is not installed; manifests were not parsed") from e


def _is_dockerfile(base: str) -> bool:
    low = base.lower()
    return (base in ("Dockerfile", "Containerfile")
            or base.startswith(("Dockerfile.", "Containerfile."))
            or low.endswith(".dockerfile"))


def _classify_secret_file(rel: str, root: str) -> Optional[str]:
    base = rel.rsplit("/", 1)[-1]
    low = base.lower()
    if _is_dockerfile(base):
        return "dockerfile"
    if low.endswith((".tf", ".tfvars", ".hcl")):
        return "terraform"
    if low.endswith((".yaml", ".yml")):
        d = os.path.dirname(os.path.join(root, rel))
        if re.match(r"^values([.-].*)?\.ya?ml$", low) and (
                os.path.exists(os.path.join(d, "Chart.yaml"))
                or os.path.exists(os.path.join(d, "Chart.yml"))):
            return "helm-values"
        if re.match(r"^(docker-)?compose([.-].*)?\.ya?ml$", low):
            return "compose"
        return "yaml"
    if low.endswith((".json", ".template")):
        return "json"
    return None


def _scalar_str(yaml, node) -> Optional[str]:
    """A plain or quoted string scalar's value; None for an intrinsic (!Ref, !Sub …), a
    number, a bool or anything that is not a scalar."""
    if not isinstance(node, yaml.ScalarNode):
        return None
    if node.tag.startswith("!") or node.tag not in ("tag:yaml.org,2002:str",):
        return None
    return node.value


def _mapping(yaml, node) -> Dict[str, object]:
    out: Dict[str, object] = {}
    if isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            if isinstance(k, yaml.ScalarNode):
                out[k.value] = v
    return out


def _walk_nodes(yaml, node, path=()):
    """(key, value-node, path) for every mapping entry under ``node``."""
    if isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            if isinstance(k, yaml.ScalarNode):
                yield k.value, v, path
                yield from _walk_nodes(yaml, v, path + (k.value,))
    elif isinstance(node, yaml.SequenceNode):
        for i, item in enumerate(node.value):
            yield from _walk_nodes(yaml, item, path + (i,))


def _env_literals(yaml, node):
    """(name, value, line) for env entries under ``node``: Kubernetes ``env: - name/value``."""
    for key, val, _ in _walk_nodes(yaml, node):
        if key != "env" or not isinstance(val, yaml.SequenceNode):
            continue
        for item in val.value:
            m = _mapping(yaml, item)
            name, value = m.get("name"), m.get("value")
            if isinstance(name, yaml.ScalarNode) and value is not None:
                sv = _scalar_str(yaml, value)
                if sv is not None:
                    yield name.value, sv, value.start_mark.line + 1


@dataclass
class _Raw:
    rule: str
    path: str
    line: int
    key: str
    value: str


def _scan_yaml(text: str, rel: str, kind: str, yaml) -> Tuple[List[_Raw], List[str]]:
    out: List[_Raw] = []
    notes: List[str] = []
    try:
        docs = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError as e:                       # templated YAML (Helm) is common
        notes.append(f"{rel}: not parsed as YAML ({type(e).__name__}); line rules only")
        return out, notes
    for doc in docs:
        top = _mapping(yaml, doc)
        k8s_kind = _scalar_str(yaml, top.get("kind")) if top.get("kind") is not None else None
        if kind == "helm-values":
            for key, val, _ in _walk_nodes(yaml, doc):
                sv = _scalar_str(yaml, val)
                if sv is not None and secretish_key(key) and literal_credential(sv):
                    out.append(_Raw("OW-SEC-06", rel, val.start_mark.line + 1, key, sv))
            continue
        if kind == "compose":
            for svc in _mapping(yaml, top.get("services")).values():
                env = _mapping(yaml, svc).get("environment")
                if isinstance(env, yaml.MappingNode):
                    for k, v in env.value:
                        sv = _scalar_str(yaml, v)
                        if isinstance(k, yaml.ScalarNode) and sv is not None and \
                                secretish_key(k.value) and literal_credential(sv):
                            out.append(_Raw("OW-SEC-07", rel, v.start_mark.line + 1, k.value, sv))
                elif isinstance(env, yaml.SequenceNode):
                    for item in env.value:
                        sv = _scalar_str(yaml, item)
                        if sv and "=" in sv:
                            k, v = sv.split("=", 1)
                            if secretish_key(k) and literal_credential(v):
                                out.append(_Raw("OW-SEC-07", rel, item.start_mark.line + 1, k, v))
            continue
        if k8s_kind == "Secret":
            for section in ("data", "stringData"):
                for k, v in (_mapping(yaml, top.get(section)) or {}).items():
                    sv = _scalar_str(yaml, v)
                    if sv and not _PLACEHOLDER.match(sv.strip()):
                        out.append(_Raw("OW-SEC-01", rel, v.start_mark.line + 1, k, sv))
            continue
        if k8s_kind == "ConfigMap":
            for k, v in (_mapping(yaml, top.get("data")) or {}).items():
                sv = _scalar_str(yaml, v)
                if sv is not None and secretish_key(k) and literal_credential(sv):
                    out.append(_Raw("OW-SEC-02", rel, v.start_mark.line + 1, k, sv))
            continue
        if k8s_kind:
            for name, sv, line in _env_literals(yaml, doc):
                if secretish_key(name) and literal_credential(sv):
                    out.append(_Raw("OW-SEC-07", rel, line, name, sv))
            continue
        if "Resources" in top or "AWSTemplateFormatVersion" in top:
            for pname, pnode in _mapping(yaml, top.get("Parameters")).items():
                p = _mapping(yaml, pnode)
                noecho = p.get("NoEcho")
                dv = _scalar_str(yaml, p.get("Default")) if p.get("Default") is not None else None
                if isinstance(noecho, yaml.ScalarNode) and str(noecho.value).lower() == "true" \
                        and dv and not _PLACEHOLDER.match(dv.strip()):
                    out.append(_Raw("OW-SEC-04", rel, p["Default"].start_mark.line + 1, pname, dv))
            for key, val, _ in _walk_nodes(yaml, top.get("Resources")):
                sv = _scalar_str(yaml, val)
                if sv is not None and secretish_key(key) and literal_credential(sv):
                    out.append(_Raw("OW-SEC-04", rel, val.start_mark.line + 1, key, sv))
    return out, notes


_TF_ASSIGN = re.compile(r'^\s*"?(?P<k>[A-Za-z_][A-Za-z0-9_.-]*)"?\s*=\s*'
                        r'"(?P<v>(?:[^"\\]|\\.)*)"\s*(?:#.*|//.*)?$')
_TF_VARIABLE = re.compile(r'^\s*variable\s+"(?P<n>[^"]+)"')
_DOCKER_ENV = re.compile(r"^\s*(?P<ins>ENV|ARG)\s+(?P<rest>.+?)\s*$", re.I)
_JSON_PAIR = re.compile(r'"(?P<k>[^"]+)"\s*:\s*"(?P<v>(?:[^"\\]|\\.)*)"')


def _scan_terraform(text: str, rel: str) -> List[_Raw]:
    out: List[_Raw] = []
    var_name, depth, var_depth = None, 0, -1
    for i, line in enumerate(text.split("\n"), 1):
        mv = _TF_VARIABLE.match(line)
        if mv:
            var_name, var_depth = mv.group("n"), depth
        m = _TF_ASSIGN.match(line)
        if m:
            k, v = m.group("k"), m.group("v")
            if secretish_key(k) and literal_credential(v):
                out.append(_Raw("OW-SEC-03", rel, i, k, v))
            elif k == "default" and var_name and depth > var_depth and \
                    secretish_key(var_name) and literal_credential(v):
                out.append(_Raw("OW-SEC-03", rel, i, var_name, v))
        depth += line.count("{") - line.count("}")
        if var_name is not None and depth <= var_depth:
            var_name, var_depth = None, -1
    return out


def _scan_dockerfile(text: str, rel: str) -> List[_Raw]:
    import shlex                                       # noqa: PLC0415 - local use only
    out: List[_Raw] = []
    for i, line in enumerate(text.split("\n"), 1):
        m = _DOCKER_ENV.match(line)
        if not m:
            continue
        rest = m.group("rest")
        try:
            toks = shlex.split(rest, posix=True)
        except ValueError:
            continue
        pairs = []
        if toks and "=" in toks[0]:
            pairs = [t.split("=", 1) for t in toks if "=" in t]
        elif len(toks) >= 2 and m.group("ins").upper() == "ENV":
            pairs = [[toks[0], " ".join(toks[1:])]]
        for k, v in pairs:
            if secretish_key(k) and literal_credential(v):
                out.append(_Raw("OW-SEC-05", rel, i, k, v))
    return out


def _scan_cfn_json(text: str, rel: str) -> List[_Raw]:
    if "AWSTemplateFormatVersion" not in text and '"AWS::' not in text:
        return []
    out: List[_Raw] = []
    for i, line in enumerate(text.split("\n"), 1):
        for m in _JSON_PAIR.finditer(line):
            k, v = m.group("k"), m.group("v")
            if secretish_key(k) and literal_credential(v):
                out.append(_Raw("OW-SEC-04", rel, i, k, v))
    return out


def scan_overwatch_secrets(root: str, *, salt: bytes, known: KnownSecrets,
                           max_files: int = MAX_FILES
                           ) -> Tuple[List[SecretHit], List[str], List[str]]:
    """MonitorCloud's own secret rules over a source tree. Returns (hits, gaps, notes): a GAP
    is something that was not evaluated (the file budget, an unreadable file, PyYAML
    missing) and makes the run incomplete; a note is a narrowing that is stated but is
    not one (a templated YAML file read by line rules only)."""
    raws: List[_Raw] = []
    gaps: List[str] = []
    notes: List[str] = []
    seen = 0
    yaml = None
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fn in sorted(filenames):
            rel = os.path.relpath(os.path.join(dirpath, fn), root).replace("\\", "/")
            kind = _classify_secret_file(rel, root)
            if kind is None:
                continue
            if seen >= max_files:
                gaps.append(f"{rel}: file budget of {max_files} reached; not read")
                continue
            seen += 1
            full = os.path.join(root, rel)
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    gaps.append(f"{rel}: larger than {MAX_FILE_BYTES} bytes; not read")
                    continue
                with open(full, encoding="utf-8") as fh:
                    text = fh.read()
            except (OSError, UnicodeDecodeError) as e:
                gaps.append(f"{rel}: unreadable ({type(e).__name__})")
                continue
            try:
                if kind == "terraform":
                    raws.extend(_scan_terraform(text, rel))
                elif kind == "dockerfile":
                    raws.extend(_scan_dockerfile(text, rel))
                elif kind == "json":
                    raws.extend(_scan_cfn_json(text, rel))
                else:
                    if kind == "yaml" and "kind:" not in text and "Resources" not in text:
                        continue
                    if yaml is None:
                        try:
                            yaml = _yaml()
                        except YamlUnavailable as e:
                            gaps.append(f"{rel}: {e}")
                            continue
                    got, n = _scan_yaml(text, rel, kind, yaml)
                    raws.extend(got)
                    notes.extend(n)
            except (RecursionError, MemoryError, ValueError, TypeError, AttributeError) as e:
                # a hostile or pathological file (a YAML nested ten thousand deep) is a gap
                # for that file, never a crash of the run
                gaps.append(f"{rel}: not evaluated ({type(e).__name__})")
    hits: List[SecretHit] = []
    dedup = set()
    for r in raws:
        key = (r.rule, r.path, r.line, r.key)
        if key in dedup:
            continue
        dedup.add(key)
        known.add(r.value)
        if r.rule == "OW-SEC-01":                      # a Secret's data is base64: sweep
            known.add(_b64_text(r.value))              # for the decoded value as well
        spec = OW_SECRET_RULES[r.rule]
        hits.append(SecretHit(
            rule_id=r.rule, title=f"{spec['name']} (key `{r.key[:80]}`)", severity=spec["severity"],
            path=r.path, start_line=r.line, end_line=r.line, preview=secret_preview(r.value),
            length=len(r.value), entropy=round(gitleaks_entropy(r.value), 2),
            fingerprint=secret_fingerprint(r.value, salt), recovered=True))
    return hits, gaps, notes


def _b64_text(value: str) -> Optional[str]:
    import base64                                      # noqa: PLC0415 - local use only
    import binascii                                    # noqa: PLC0415 - local use only
    try:
        raw = base64.b64decode(value.strip(), validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return text if text.isprintable() else None


def reconcile_secret_hits(gitleaks: List[SecretHit], own: List[SecretHit]
                          ) -> Tuple[List[SecretHit], List[SecretHit]]:
    """One secret, one finding. A gitleaks hit and a MonitorCloud hit on the same file and
    line with the same salted fingerprint are the same value: gitleaks' named rule
    (``github-pat``, ``stripe-access-token``) wins over MonitorCloud's, and MonitorCloud's
    context rule (a ConfigMap, a Secret manifest, a Dockerfile ENV) wins over gitleaks'
    ``generic-*`` rule, because it says where the value is and how to fix it. An
    unrecovered gitleaks hit on a line suppresses MonitorCloud's hit there, since the two
    cannot be told apart. This is what the salted hash is for."""
    by_key: Dict[Tuple[str, int, str], SecretHit] = {}
    for h in gitleaks:
        by_key.setdefault((h.path, h.start_line, h.fingerprint), h)
    blind = {(h.path, h.start_line) for h in gitleaks if not h.recovered}
    drop: set = set()
    own_keep: List[SecretHit] = []
    for h in own:
        g = by_key.get((h.path, h.start_line, h.fingerprint))
        if g is not None:
            if g.rule_id.lower().startswith("generic"):
                drop.add(id(g))
                own_keep.append(h)
            continue
        if (h.path, h.start_line) not in blind:
            own_keep.append(h)
    return [h for h in gitleaks if id(h) not in drop], own_keep


# ═══════════════════════════════════════════════════════════════════════════════
#  SARIF / CycloneDX normalisation
# ═══════════════════════════════════════════════════════════════════════════════
def _sev_tags(sev: str, cwe: str) -> dict:
    return {"tags": ["security", "secret", f"external/cwe/{cwe.lower()}"],
            "security-severity": _SECURITY_SEVERITY.get(sev, "8.0")}


def build_secret_sarif(tool: str, version: str, hits: List[SecretHit], *,
                       complete: bool = True, notifications: Sequence[str] = (),
                       salt_scope: str = "run", rule_specs: Optional[Dict[str, dict]] = None
                       ) -> dict:
    """A secrets SARIF document built FIELD BY FIELD from reduced hits. Nothing an engine
    wrote is copied in: no snippet, no match text, no engine fingerprint."""
    rules: Dict[str, dict] = {}
    results = []
    for h in hits:
        spec = (rule_specs or {}).get(h.rule_id)
        cwe = spec["cwe"] if spec else "CWE-798"
        if h.rule_id not in rules:
            rules[h.rule_id] = {
                "id": h.rule_id,
                "name": (spec["name"] if spec else h.title)[:200],
                "shortDescription": {"text": (spec["name"] if spec else h.title)[:200]},
                "fullDescription": {"text": spec["help"] if spec else
                                    "A credential is present in a file of the scanned source."},
                "help": {"text": spec["fix"] if spec else
                         "Rotate the credential first, then remove it from the file and its "
                         "history and load it from a secret store at run time."},
                "properties": _sev_tags(h.severity, cwe),
            }
        bits = [f"{h.title} in {h.path}:{h.start_line}"]
        if h.layer:
            bits.append(f"image layer {h.layer[:19]}")
        if h.preview:
            bits.append(f"value {h.preview}")
        if h.length:
            bits.append(f"{h.length} characters")
        if h.entropy is not None:
            bits.append(f"entropy {h.entropy}")
        results.append({
            "ruleId": h.rule_id,
            "level": _LEVEL.get(h.severity, "error"),
            "message": {"text": ("; ".join(bits) + ". Rotate it; deleting the file does not "
                                 "revoke it.")[:MAX_MESSAGE]},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": h.path},
                "region": {"startLine": h.start_line, "endLine": h.end_line}}}],
            "partialFingerprints": {"overwatchSecret/v1": h.fingerprint},
            "properties": {"severity": h.severity,
                           "secret": {"preview": h.preview, "length": h.length,
                                      "entropy": h.entropy, "recovered": h.recovered,
                                      "fingerprint_scope": salt_scope}},
        })
    return _sarif_doc(tool, version, list(rules.values()), results, complete, notifications)


def _sarif_doc(tool: str, version: str, rules: list, results: list, complete: bool,
               notifications: Sequence[str], engine: str = "") -> dict:
    notes = [{"level": "error" if not complete else "warning", "message": {"text": str(n)[:500]}}
             for n in list(notifications)[:MAX_NOTIFICATIONS]]
    return {
        "version": "2.1.0", "$schema": SARIF_SCHEMA,
        "runs": [{
            "tool": {"driver": {"name": tool, "version": version or "", "rules": rules}},
            "invocations": [{"executionSuccessful": bool(complete),
                             "toolExecutionNotifications": notes}],
            "results": results,
            "properties": {"overwatch": {"runner": f"{RUNNER_NAME}/{RUNNER_VERSION}",
                                         "engine": engine or tool, "complete": bool(complete)}},
        }],
    }


def gap_sarif(engine: str, tool: str, version: str, reason: str) -> dict:
    """The document posted IN PLACE of an engine that did not complete: zero results,
    ``executionSuccessful: false``, and a notification naming the engine. A consumer that
    reads it cannot mistake the absence of results for a clean scan."""
    return _sarif_doc(tool, version, [], [], False,
                      [f"NOT EVALUATED: engine {engine} did not complete: {reason}"], engine)


def _txt(node, cap: int = MAX_MESSAGE) -> str:
    if isinstance(node, dict):
        node = node.get("text") or node.get("markdown") or ""
    return str(node or "")[:cap]


def _strip_prefix(rule_id: str) -> str:
    """Opengrep prefixes a rule id with the path it was loaded from
    (``rules.opengrep.overwatch.python.x``). The id is what the rule says it is."""
    i = rule_id.find("overwatch.")
    return rule_id[i:] if i > 0 else rule_id


def _clean_rule(r: dict, strip: bool) -> dict:
    rid = str(r.get("id") or "")
    out = {"id": _strip_prefix(rid) if strip else rid}
    name = r.get("name")
    if name:
        out["name"] = (_strip_prefix(str(name)) if strip else str(name))[:200]
    for k in ("shortDescription", "fullDescription", "help"):
        if r.get(k):
            out[k] = {"text": _txt(r[k], 2000)}
    lvl = (r.get("defaultConfiguration") or {}).get("level")
    if lvl in _LEVEL_BAND:
        out["defaultConfiguration"] = {"level": lvl}
    props = r.get("properties") or {}
    keep = {}
    if isinstance(props.get("tags"), list):
        keep["tags"] = [str(t)[:100] for t in props["tags"]][:20]
    for k in ("security-severity", "precision", "cwe", "severity"):
        if isinstance(props.get(k), (str, int, float, list)):
            keep[k] = props[k]
    if keep:
        out["properties"] = keep
    return out


def _clean_location(loc: dict, root: Optional[str]) -> Optional[dict]:
    pl = (loc or {}).get("physicalLocation") or {}
    uri = (pl.get("artifactLocation") or {}).get("uri")
    if not uri:
        return None
    region = pl.get("region") or {}
    reg = {k: region[k] for k in ("startLine", "endLine", "startColumn", "endColumn")
           if isinstance(region.get(k), int)}
    out = {"artifactLocation": {"uri": rel_uri(uri, root)}}
    if reg:
        out["region"] = reg
    return {"physicalLocation": out}


def _clean_result(res: dict, root: Optional[str], strip: bool, tool: str) -> dict:
    """An engine's result reduced to what the hub reads, rebuilt key by key: no snippet,
    no context region, no engine fingerprint, no fix text, no attachments."""
    rid = str(res.get("ruleId") or "")
    rid = _strip_prefix(rid) if strip else rid
    out: dict = {"ruleId": rid}
    if isinstance(res.get("ruleIndex"), int):
        out["ruleIndex"] = res["ruleIndex"]
    if res.get("level") in _LEVEL_BAND:
        out["level"] = res["level"]
    out["message"] = {"text": _txt(res.get("message"))}
    locs = [c for c in (_clean_location(x, root) for x in (res.get("locations") or [])
                        if isinstance(x, dict)) if c]
    out["locations"] = locs
    first = locs[0]["physicalLocation"] if locs else {}
    key = "|".join((tool, rid, (first.get("artifactLocation") or {}).get("uri", ""),
                    str((first.get("region") or {}).get("startLine", ""))))
    out["partialFingerprints"] = {"overwatchRunner/v1":
                                  hashlib.sha256(key.encode()).hexdigest()[:32]}
    flows = []
    for cf in res.get("codeFlows") or []:
        tfs = []
        for tf in (cf or {}).get("threadFlows") or []:
            steps = []
            for step in (tf or {}).get("locations") or []:
                loc = _clean_location((step or {}).get("location") or {}, root)
                if loc:
                    steps.append({"location": loc})
            if steps:
                tfs.append({"locations": steps})
        if tfs:
            flows.append({"threadFlows": tfs})
    if flows:
        out["codeFlows"] = flows
    props = res.get("properties") or {}
    keep = {k: props[k] for k in ("severity", "security-severity", "cwe", "job")
            if isinstance(props.get(k), (str, int, float, list))}
    if keep:
        out["properties"] = keep
    return out


def normalise_sarif(doc, *, tool: str, version: str = "", root: Optional[str] = None,
                    strip_rule_prefix: bool = False, engine: str = "") -> dict:
    """An engine's SARIF → the runner's SARIF: the driver renamed to the tool name the
    hub routes on, results rebuilt by :func:`_clean_result`, and an invocation that keeps
    the engine's own ``executionSuccessful`` (absent counts as true) and notifications."""
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        raise ValueError("not a SARIF document (no runs[])")
    rules: list = []
    results: list = []
    notes: List[str] = []
    complete = True
    ver = version
    for run in doc["runs"]:
        if not isinstance(run, dict):
            continue
        driver = ((run.get("tool") or {}).get("driver")) or {}
        ver = ver or str(driver.get("semanticVersion") or driver.get("version") or "")
        run_rules = [_clean_rule(r, strip_rule_prefix) for r in driver.get("rules") or []
                     if isinstance(r, dict)]
        rules.extend(run_rules)
        default_level = {r["id"]: r["defaultConfiguration"]["level"] for r in run_rules
                         if r.get("defaultConfiguration")}
        for r in run.get("results") or []:
            if isinstance(r, dict):
                res = _clean_result(r, root, strip_rule_prefix, tool)
                # Opengrep states the level on the rule only; a result without one would
                # read as MEDIUM in the hub whatever the rule said.
                if "level" not in res and res["ruleId"] in default_level:
                    res["level"] = default_level[res["ruleId"]]
                results.append(res)
        for inv in run.get("invocations") or []:
            if not isinstance(inv, dict):
                continue
            if inv.get("executionSuccessful") is False:
                complete = False
            for n in inv.get("toolExecutionNotifications") or []:
                notes.append(_txt((n or {}).get("message"), 500))
    # a rule's index is relative to ITS run; across merged runs it is not, so drop it
    if len(doc["runs"]) > 1:
        for r in results:
            r.pop("ruleIndex", None)
    return _sarif_doc(tool, ver, rules, results, complete, notes, engine)


def normalise_cyclonedx(doc, *, vulnerability_report: bool) -> dict:
    """A CycloneDX document passed through. For a vulnerability scan an absent
    ``vulnerabilities`` array is made explicit, so a clean result lands in the hub's CVE
    lane as the scanner's clean verdict rather than as an SBOM the hub re-derives CVEs from."""
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise ValueError("not a CycloneDX document")
    out = copy.deepcopy(doc)
    if vulnerability_report and not isinstance(out.get("vulnerabilities"), list):
        out["vulnerabilities"] = []
    if not vulnerability_report:
        out.pop("vulnerabilities", None)
    return out


def severity_counts(doc: dict) -> Dict[str, int]:
    """Findings per band in a normalised document, for --fail-on and the summary."""
    out = {s: 0 for s in SEVERITIES}
    if doc.get("bomFormat") == "CycloneDX":
        for v in doc.get("vulnerabilities") or []:
            best = 0
            for r in (v or {}).get("ratings") or []:
                best = max(best, _SEV_RANK.get(str((r or {}).get("severity", "")).upper(), 0))
            if best:
                out[SEVERITIES[4 - best]] += 1
        return out
    for run in doc.get("runs") or []:
        rule_sev = {}
        for r in (run.get("tool") or {}).get("driver", {}).get("rules") or []:
            ss = (r.get("properties") or {}).get("security-severity")
            try:
                f = float(ss)
                rule_sev[r.get("id")] = ("CRITICAL" if f >= 9 else "HIGH" if f >= 7 else
                                         "MEDIUM" if f >= 4 else "LOW")
            except (TypeError, ValueError):
                pass
        for res in run.get("results") or []:
            sev = str((res.get("properties") or {}).get("severity") or "").upper()
            if sev not in _SEV_RANK:
                sev = rule_sev.get(res.get("ruleId")) or _LEVEL_BAND.get(res.get("level"), "MEDIUM")
            out[sev] += 1
    return out


# ═══════════════════════════════════════════════════════════════════════════════
#  Engines
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass(frozen=True)
class EngineSpec:
    name: str
    tool: str               # the SARIF driver / source_tool the hub routes on
    binary: str             # "" = in-process
    mode: str               # "repo" | "image"
    output: str             # "sarif" | "cyclonedx" | "gitleaks-json" | "trivy-json" | "inproc"
    lane: str               # what the hub does with it, for the summary and the docs
    ok_codes: Tuple[int, ...] = (0,)


ENGINES: Tuple[EngineSpec, ...] = (
    EngineSpec("gitleaks", "gitleaks", "gitleaks", "repo", "gitleaks-json", "sast:secrets"),
    EngineSpec("overwatch-secrets", "overwatch-secrets", "", "repo", "inproc", "sast:secrets"),
    EngineSpec("opengrep", "opengrep", "opengrep", "repo", "sarif", "sast"),
    EngineSpec("trivy-config", "trivy-misconfig", "trivy", "repo", "sarif", "sast:iac"),
    EngineSpec("checkov", "checkov", "checkov", "repo", "sarif", "sast:iac"),
    EngineSpec("pipeline-audit", "overwatch-pipeline-audit", "python3", "repo", "sarif",
               "sast:ci-cd", (0, 1, 2)),
    EngineSpec("trivy-fs", "trivy", "trivy", "repo", "cyclonedx", "cve"),
    EngineSpec("syft", "syft", "syft", "repo", "cyclonedx", "inventory"),
    EngineSpec("trivy-image", "trivy", "trivy", "image", "cyclonedx", "cve"),
    EngineSpec("trivy-image-secrets", "trivy-secret", "trivy", "image", "trivy-json",
               "sast:secrets"),
    EngineSpec("syft-image", "syft", "syft", "image", "cyclonedx", "inventory"),
    # P5.3: MonitorCloud's own static model reader, run by path like the pipeline auditor.
    # Exit 1 (findings) and 2 (a file not fully evaluated) are results, not failures: the
    # document says which, and executionSuccessful carries the second.
    EngineSpec("model-scan", "overwatch-modelscan", "python3", "models", "sarif",
               "sast:model", (0, 1, 2)),
)
ENGINE_NAMES = tuple(e.name for e in ENGINES)


@dataclass
class RunContext:
    target: Optional[str]
    image: Optional[str]
    image_archive: Optional[str]
    work: str
    rules_dir: str
    offline: bool = False
    timeout: int = DEFAULT_ENGINE_TIMEOUT
    extra_opengrep_rules: Tuple[str, ...] = ()
    trivy_db_repository: Optional[str] = None
    auditor: str = ""
    models: Optional[str] = None
    modelscan: str = ""
    trivy_cache_dir: Optional[str] = None


def _trivy_common(ctx: RunContext, *, vuln_db: bool = True) -> List[str]:
    """Trivy's flags. ``trivy config`` has no vulnerability database and REJECTS the
    database flags (``unknown flag: --offline-scan``, observed with 0.76.1), so they are
    added only for the subcommands that read one. ``--cache-dir`` is global: an air-gapped
    run points it at a database copied in from a connected host."""
    a = ["--quiet", "--skip-version-check", "--disable-telemetry", "--skip-check-update",
         "--timeout", f"{max(60, ctx.timeout - 30)}s"]
    if ctx.trivy_cache_dir:
        a += ["--cache-dir", ctx.trivy_cache_dir]
    if not vuln_db:
        return a
    a.append("--offline-scan")                         # no Maven Central lookups
    if ctx.offline:
        a += ["--skip-db-update", "--skip-java-db-update"]
    elif ctx.trivy_db_repository:
        a += ["--db-repository", ctx.trivy_db_repository]
    return a


def _image_args(ctx: RunContext) -> List[str]:
    if ctx.image_archive:
        return ["--input", ctx.image_archive]
    return ["--image-src", "remote", ctx.image]


def engine_argv(spec: EngineSpec, ctx: RunContext, out: str) -> List[str]:
    """The exact command line for an engine. Lists only: nothing is ever handed to a shell."""
    t = ctx.target or ""
    if spec.name == "gitleaks":
        cfg = os.path.join(ctx.rules_dir, "gitleaks", "overwatch.toml")
        return ["gitleaks", "dir", t, "--config", cfg,
                "--redact", "--report-format", "json", "--report-path", out, "--exit-code", "0",
                "--no-banner", "--log-level", "error", "--timeout", str(ctx.timeout)]
    if spec.name == "opengrep":
        a = ["opengrep", "scan", "--config", os.path.join(ctx.rules_dir, "opengrep")]
        for extra in ctx.extra_opengrep_rules:
            a += ["--config", extra]
        return a + [f"--sarif-output={out}", "--disable-version-check", "--quiet", t]
    if spec.name == "trivy-config":
        return ["trivy", "config", *_trivy_common(ctx, vuln_db=False), "--format", "sarif",
                "--output", out, t]
    if spec.name == "checkov":
        return ["checkov", "-d", t, "--skip-download", "--quiet", "--compact", "--soft-fail",
                "-o", "sarif", "--output-file-path", out,
                "--skip-framework", "secrets", "sca_package", "sca_image"]
    if spec.name == "pipeline-audit":
        return [sys.executable, "-I", ctx.auditor, t, "--sarif", out, "--fail-on", "CRITICAL"]
    if spec.name == "model-scan":
        return [sys.executable, "-I", ctx.modelscan, ctx.models or "", "--sarif", out,
                "--fail-on", "CRITICAL"]
    if spec.name == "trivy-fs":
        return ["trivy", "fs", *_trivy_common(ctx), "--scanners", "vuln", "--format",
                "cyclonedx", "--output", out, t]
    if spec.name == "syft":
        return ["syft", "scan", f"dir:{t}", "-q", "-o", f"cyclonedx-json={out}"]
    if spec.name == "trivy-image":
        return ["trivy", "image", *_trivy_common(ctx), "--scanners", "vuln", "--format",
                "cyclonedx", "--output", out, *_image_args(ctx)]
    if spec.name == "trivy-image-secrets":
        return ["trivy", "image", *_trivy_common(ctx), "--scanners", "secret", "--format",
                "json", "--output", out, *_image_args(ctx)]
    if spec.name == "syft-image":
        src = (f"docker-archive:{ctx.image_archive}" if ctx.image_archive
               else f"registry:{ctx.image}")
        return ["syft", "scan", src, "-q", "-o", f"cyclonedx-json={out}"]
    raise ValueError(f"no command line for engine {spec.name}")


@dataclass
class ExecResult:
    returncode: Optional[int]
    timed_out: bool = False
    missing: bool = False
    stderr_tail: str = ""


#: Each engine's own phone-home, switched off by the runner itself rather than trusted to
#: the image: Syft's update check, Checkov's PyPI update check and its platform mapping
#: download, Opengrep's version check, Trivy's version check and usage telemetry (Trivy
#: and Opengrep also get the matching flags in their command lines).
ENGINE_QUIET_ENV = {
    "SYFT_CHECK_FOR_APP_UPDATE": "false",
    "CKV_SKIP_PACKAGE_UPDATE_CHECK": "true",
    "BC_SKIP_MAPPING": "TRUE",
    "TRIVY_SKIP_VERSION_CHECK": "true",
    "TRIVY_DISABLE_TELEMETRY": "true",
}


def engine_env(environ: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """The environment an engine runs with: the runner's, minus the hub token and the
    salt, plus every engine's phone-home switched off."""
    env = dict(os.environ if environ is None else environ)
    for k in _PRIVATE_ENV:
        env.pop(k, None)
    env.pop("OPENGREP_ENABLE_VERSION_CHECK", None)
    env.update(ENGINE_QUIET_ENV)
    return env


def _default_exec(engine: str, argv: List[str], *, timeout: int, env: Dict[str, str],
                  out: str) -> ExecResult:
    """THE ONLY PLACE A PROCESS IS STARTED. An argument list, never a shell; stdin closed;
    stdout discarded (every engine writes its report to ``out``); the engine killed at the
    timeout. ``engine`` is unused here and exists for the test seam.

    The engine runs IN THE RUNNER'S PRIVATE WORK DIRECTORY (the one ``out`` sits in), never
    in the caller's working directory. In CI that directory is the checkout being scanned;
    Trivy reads ``trivy.yaml`` and ``.trivyignore`` from it and Syft ``.syft.yaml``. A
    committed ``trivy.yaml`` with ``scan: skip-files: ["**/*.tf"]`` made ``trivy config``
    report a COMPLETE, clean run over a tree with seven HIGH findings (observed with the
    pinned 0.76.1 when the runner was started in the checkout, as a GitLab job starts it),
    and one setting ``db: repository`` would have pointed the database download at a host
    of the repository's choosing. Every path the runner hands an engine is absolute."""
    import subprocess                                  # noqa: PLC0415 - confined (Section H)
    exe = shutil.which(argv[0], path=env.get("PATH")) if not os.path.isabs(argv[0]) else argv[0]
    if not exe or not os.path.exists(exe):
        return ExecResult(None, missing=True)
    cwd = os.path.dirname(os.path.abspath(out))         # the 0700 work dir, never the checkout
    try:
        cp = subprocess.run([exe, *argv[1:]], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                            timeout=timeout, env=env, cwd=cwd, shell=False, check=False)
    except subprocess.TimeoutExpired:
        return ExecResult(None, timed_out=True)
    except OSError as e:
        return ExecResult(None, missing=True, stderr_tail=type(e).__name__)
    tail = (cp.stderr or b"")[-2000:].decode("utf-8", "replace")
    return ExecResult(cp.returncode, stderr_tail=tail)


# ═══════════════════════════════════════════════════════════════════════════════
#  Posting to the hub
# ═══════════════════════════════════════════════════════════════════════════════
class PostRefused(ValueError):
    """The hub URL, account, workspace or token failed validation; nothing was sent."""


_ACCOUNT_RE = re.compile(r"^[0-9]{12}$")
_WORKSPACE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_TOKEN_RE = re.compile(r"^[\x21-\x7e]{8,4096}$")
#: A CI variable reference that its platform did not resolve, and so arrived as text:
#: Azure DevOps ``$(NAME)``, shell/CircleCI ``${NAME}`` and ``$NAME``, GitLab ``$[[ … ]]``,
#: Harness ``<+…>``, Concourse ``((…))``, Windows ``%NAME%``. A missing secret variable is
#: left in place literally by Azure DevOps, and the literal passes the printable-token
#: check: it would be posted as the bearer token, refused with a 401 and read as a hub
#: problem. Said here instead, before anything runs. Hub tokens never take these shapes.
UNRESOLVED_REFERENCE = re.compile(
    r"^(?:\$\(.*\)|\$\{.*\}|\$\[\[.*\]\]|<\+.*>|\(\(.*\)\)|%[A-Za-z_]\w*%|\$[A-Za-z_]\w*)$")
#: A container image reference that cannot move: a name (starting alphanumeric, so it can
#: never be read as a docker option), then ``@sha256:`` and 64 lowercase hex.
PINNED_IMAGE = re.compile(r"^[A-Za-z0-9][^\s@]*@sha256:[0-9a-f]{64}\Z")


def unresolved_reference(value: Optional[str]) -> bool:
    return bool(value) and bool(UNRESOLVED_REFERENCE.match(value.strip()))


def validate_hub(hub_url: str, account_id: str, workspace_id: Optional[str],
                 token: str) -> str:
    """The ingest URL, or PostRefused. HTTPS only, a host and nothing else: no
    credentials in the URL, no query, no fragment. The account is 12 digits, the
    workspace a header-safe token, and the bearer token printable with no whitespace, so
    nothing here can split a header. A token that is a CI variable reference its platform
    never resolved is refused by its shape, without echoing it."""
    parts = urllib.parse.urlsplit(hub_url or "")
    if parts.scheme != "https":
        raise PostRefused("hub URL must be https:// (the bearer token is never sent unencrypted)")
    if not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise PostRefused("the hub URL must name a host (optionally a port and a path) "
                          "with no credentials, query or fragment")
    if not _ACCOUNT_RE.match(account_id or ""):
        raise PostRefused("account id must be exactly 12 digits")
    if workspace_id and not _WORKSPACE_RE.match(workspace_id):
        raise PostRefused("workspace id must be 1-128 characters of [A-Za-z0-9._:-]")
    if unresolved_reference(token):
        raise PostRefused("the ingest token is an unresolved CI variable reference, not a "
                          "token: the secret was not found in your CI's secret store")
    if not _TOKEN_RE.match(token or ""):
        raise PostRefused("the ingest token is missing or malformed (set OW_TOKEN or "
                          "--token-file); refusing to post without it")
    base = hub_url.rstrip("/")
    return f"{base}/api/accounts/{account_id}/ingest"


def _default_post(url: str, body: bytes, headers: Dict[str, str], *, timeout: float,
                  cafile: Optional[str]) -> Tuple[int, bytes]:
    """THE ONLY NETWORK CALL. POST once to the operator's hub: HTTPS only (re-checked
    here), TLS verified against the system store or the operator's CA file, and NO
    redirect followed (a 3xx comes back as its status: a redirect could carry the bearer
    token to another host). Returns (status, at most 64 KiB of the response)."""
    import ssl                                         # noqa: PLC0415 - confined (Section H)
    import urllib.request                              # noqa: PLC0415 - confined (Section H)
    if urllib.parse.urlsplit(url).scheme != "https":
        raise PostRefused("refusing a non-https hub URL")
    ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):    # noqa: D401
            return None                                # → HTTPError(3xx): never followed

    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as e:
        try:
            data = e.read(MAX_RESPONSE_BYTES)
        except Exception:                              # noqa: BLE001 - body is best effort
            data = b""
        return e.code, data


# ═══════════════════════════════════════════════════════════════════════════════
#  Orchestration
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass
class Outcome:
    engine: str
    tool: str
    lane: str
    doc: dict
    complete: bool
    reason: str = ""
    counts: Dict[str, int] = field(default_factory=dict)
    posted: Optional[bool] = None
    http_status: Optional[int] = None
    hits: Optional[List[SecretHit]] = None     # secret engines: the reduced hits
    notes: List[str] = field(default_factory=list)
    version: str = ""


def _log(msg: str) -> None:
    print(f"[{RUNNER_NAME}] {msg}", file=sys.stderr)


def read_engine_versions(path: Optional[str] = None) -> Dict[str, str]:
    """Pinned versions from the image's engines.lock (next to this file in the image)."""
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "engines.lock")
    out: Dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                bits = line.split()
                if len(bits) >= 2 and not bits[0].startswith("#"):
                    out[bits[0]] = bits[1]
    except OSError:
        pass
    return out


def _version_for(spec: EngineSpec, versions: Dict[str, str]) -> str:
    if spec.name == "overwatch-secrets":
        return RUNNER_VERSION
    if spec.name in ("pipeline-audit", "model-scan"):
        return ""
    return versions.get(spec.binary, "")


def _load_json(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _checkov_output(out_dir: str) -> str:
    return os.path.join(out_dir, "results_sarif.sarif")


def _secret_outcome(spec: EngineSpec, version: str, hits: List[SecretHit], *, complete: bool,
                    notes: List[str], reason: str, salt_scope: str) -> Outcome:
    o = Outcome(spec.name, spec.tool, spec.lane, {}, complete, reason, hits=hits, notes=notes,
                version=version)
    rebuild_secret_doc(o, salt_scope)
    return o


def rebuild_secret_doc(o: Outcome, salt_scope: str) -> None:
    o.doc = build_secret_sarif(o.tool, o.version, o.hits or [], complete=o.complete,
                               notifications=o.notes, salt_scope=salt_scope,
                               rule_specs=OW_SECRET_RULES if o.engine == "overwatch-secrets"
                               else None)


_COMMIT_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")


def clean_repo_uri(uri: Optional[str]) -> str:
    """``--repo-uri`` without any ``user:password@``. GitLab's ``CI_REPOSITORY_URL`` and
    many clone URLs embed a job token; the value is written into every SARIF document and
    into the log, so the credential is removed before either. ``git@host:path`` names a
    login, not a secret, and is kept."""
    s = str(uri or "").strip()
    head, sep, rest = s.partition("://")
    if not sep:
        return s
    authority, slash, path = rest.partition("/")
    if "@" in authority:
        authority = authority.rsplit("@", 1)[1]
    return head + sep + authority + slash + path


def stamp_provenance(outcomes: List[Outcome], repo_uri: Optional[str],
                     commit: Optional[str], ref: Optional[str]) -> int:
    """Name the code every REPOSITORY engine's SARIF scanned (AccuKnox parity P1.8): each
    run gets a SARIF ``versionControlProvenance`` entry (repositoryUri, revisionId,
    branch), which the hub reads to record which repository and commit a finding was seen
    at, to trace it to the image built from that commit, and to verify a fix by a later
    clean scan. Gap documents are stamped too: a scan that did not finish is a scan of
    that commit that cannot clear anything. Image engines are left alone, because what
    they scanned is an image, not this checkout. Returns how many runs were stamped."""
    repo_uri = clean_repo_uri(repo_uri)
    if not repo_uri:
        return 0
    vcd = {"repositoryUri": repo_uri}
    if commit:
        vcd["revisionId"] = commit.lower()
    if ref:
        vcd["branch"] = ref
    modes = {e.name: e.mode for e in ENGINES}
    n = 0
    for o in outcomes:
        if modes.get(o.engine) != "repo" or not isinstance(o.doc, dict):
            continue
        for run in o.doc.get("runs") or []:
            if isinstance(run, dict):
                run["versionControlProvenance"] = [dict(vcd)]
                n += 1
    return n


def reconcile_secret_outcomes(outcomes: List[Outcome], salt_scope: str) -> None:
    """Apply :func:`reconcile_secret_hits` across the gitleaks and overwatch-secrets
    outcomes and rebuild both documents."""
    gl = next((o for o in outcomes if o.engine == "gitleaks" and o.hits is not None), None)
    ow = next((o for o in outcomes if o.engine == "overwatch-secrets" and o.hits is not None), None)
    if gl is None or ow is None:
        return
    gl.hits, ow.hits = reconcile_secret_hits(gl.hits or [], ow.hits or [])
    rebuild_secret_doc(gl, salt_scope)
    rebuild_secret_doc(ow, salt_scope)


def run_engine(spec: EngineSpec, ctx: RunContext, *, salt: bytes, salt_scope: str,
               known: KnownSecrets, execute: Callable[..., ExecResult], env: Dict[str, str],
               versions: Dict[str, str]) -> Outcome:
    version = _version_for(spec, versions)

    def gap(reason: str) -> Outcome:
        return Outcome(spec.name, spec.tool, spec.lane,
                       gap_sarif(spec.name, spec.tool, version, reason), False, reason,
                       version=version)

    if spec.name == "overwatch-secrets":
        hits, gaps, notes = scan_overwatch_secrets(ctx.target, salt=salt, known=known)
        return _secret_outcome(spec, version, hits, complete=not gaps,
                               notes=[f"NOT EVALUATED {g}" for g in gaps] + notes,
                               reason="; ".join(gaps[:3]) if gaps else "",
                               salt_scope=salt_scope)

    out = os.path.join(ctx.work, spec.name + (".d" if spec.name == "checkov" else ".out"))
    if spec.name == "checkov":
        os.makedirs(out, exist_ok=True)
    argv = engine_argv(spec, ctx, out)
    res = execute(spec.name, argv, timeout=ctx.timeout, env=env, out=out)
    if res.missing:
        return gap(f"{argv[0]} is not installed in this runner")
    if res.timed_out:
        return gap(f"timed out after {ctx.timeout}s")
    if res.returncode not in spec.ok_codes:
        return gap(f"exited with status {res.returncode}")
    report = _checkov_output(out) if spec.name == "checkov" else out
    if not os.path.isfile(report):
        return gap("wrote no report")
    try:
        raw = _load_json(report)
        if spec.output == "gitleaks-json":
            hits, notes = normalise_gitleaks(raw or [], root=ctx.target, salt=salt, known=known)
            return _secret_outcome(spec, version, hits, complete=True, notes=notes, reason="",
                                   salt_scope=salt_scope)
        if spec.output == "trivy-json":
            hits = normalise_trivy_secrets(raw, salt=salt,
                                           image=ctx.image or os.path.basename(ctx.image_archive or ""))
            return _secret_outcome(spec, version, hits, complete=True, notes=[], reason="",
                                   salt_scope=salt_scope)
        if spec.output == "sarif":
            root = ctx.models if spec.mode == "models" else ctx.target
            doc = normalise_sarif(raw, tool=spec.tool, version=version, root=root,
                                  strip_rule_prefix=(spec.name == "opengrep"), engine=spec.name)
        else:
            doc = normalise_cyclonedx(raw, vulnerability_report=spec.lane == "cve")
    except (ValueError, OSError) as e:
        return gap(f"report did not parse ({type(e).__name__})")
    finally:
        try:
            if os.path.isdir(out):
                shutil.rmtree(out, ignore_errors=True)
            elif os.path.exists(out):
                os.remove(out)                         # the engine's own report never lingers
        except OSError:
            pass
    complete = True
    if doc.get("runs"):
        complete = all(inv.get("executionSuccessful", True) is not False
                       for run in doc["runs"] for inv in run.get("invocations") or [{}])
    return Outcome(spec.name, spec.tool, spec.lane, doc, complete,
                   "" if complete else "the engine reported an incomplete run")


def select_engines(target: Optional[str], image: bool, only: Sequence[str],
                   skip: Sequence[str], models: Optional[str] = None) -> List[EngineSpec]:
    unknown = sorted((set(only) | set(skip)) - set(ENGINE_NAMES))
    if unknown:
        raise ValueError(f"unknown engine(s): {', '.join(unknown)} "
                         f"(known: {', '.join(ENGINE_NAMES)})")
    out = []
    for e in ENGINES:
        if e.mode == "repo" and not target:
            continue
        if e.mode == "image" and not image:
            continue
        if e.mode == "models" and not models:
            continue
        if only and e.name not in only:
            continue
        if e.name in skip:
            continue
        out.append(e)
    return out


def finalise_documents(outcomes: List[Outcome], known: KnownSecrets) -> List[str]:
    """The last line of defence before anything is written or posted: every document is
    swept for every value the run recovered. An occurrence is replaced; a document that
    still holds one is withheld and becomes a gap. Returns the notes to log."""
    notes = []
    for o in outcomes:
        if not len(known):
            break
        doc, n = known.scrub(o.doc)
        if n:
            notes.append(f"{o.engine}: {n} occurrence(s) of a detected secret value redacted "
                         f"from its output")
            o.doc = doc
        if known.found_in(json.dumps(o.doc)):          # pragma: no cover - belt and braces
            o.doc = gap_sarif(o.engine, o.tool, "", "withheld: redaction check failed")
            o.complete, o.reason = False, "withheld: redaction check failed"
    for o in outcomes:
        o.counts = severity_counts(o.doc)
    return notes


#: An SCM run id, minted by the hub when it started this pipeline (P1.5/P1.6).
SCM_RUN_RE = re.compile(r"^scmr-[0-9a-f]{32}\Z")
_SHA_RE = re.compile(r"^[0-9a-f]{7,64}\Z")


def _hub_headers(token: str, workspace_id: Optional[str]) -> Dict[str, str]:
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json",
               "User-Agent": f"{RUNNER_NAME}/{RUNNER_VERSION}"}
    if workspace_id:
        headers["X-Workspace-Id"] = workspace_id
    return headers


def deliver(outcomes: List[Outcome], *, url: str, token: str, workspace_id: Optional[str],
            target_resource: Optional[str], cafile: Optional[str], timeout: float,
            post: Callable[..., Tuple[int, bytes]], scm_run: Optional[str] = None) -> int:
    """POST each document once. Returns how many were NOT delivered. With ``scm_run``
    each document also names the run and the engine that produced it, so the hub can
    decorate the pull request from this run's documents alone."""
    failures = 0
    headers = _hub_headers(token, workspace_id)
    for o in outcomes:
        payload = {"doc": o.doc, "source_tool": o.tool,
                   "target_resource": target_resource or None}
        if scm_run:
            payload["scm_run"], payload["scm_engine"] = scm_run, o.engine
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        try:
            status, data = post(url, body, headers, timeout=timeout, cafile=cafile)
        except PostRefused as e:
            o.posted, failures = False, failures + 1
            _log(f"{o.engine}: not posted: {e}")
            continue
        except Exception as e:                         # noqa: BLE001 - never crash on delivery
            # urllib.error.URLError (DNS, refused, TLS verification), http.client errors,
            # timeouts: all undelivered, all logged without the request (no header, no token).
            o.posted, failures = False, failures + 1
            reason = getattr(e, "reason", e) if isinstance(e, urllib.error.URLError) else e
            _log(f"{o.engine}: not posted: {type(e).__name__}: {str(reason)[:200]}")
            continue
        o.http_status = status
        o.posted = 200 <= status < 300
        if o.posted:
            lane = ""
            try:
                lane = str(json.loads(data or b"{}").get("lane") or "")
            except ValueError:
                pass
            _log(f"{o.engine}: delivered (HTTP {status}{', lane ' + lane if lane else ''})")
        else:
            failures += 1
            detail = ""
            try:
                detail = str(json.loads(data or b"{}").get("detail") or "")[:200]
            except (ValueError, AttributeError):
                pass
            kind = "redirect refused" if 300 <= status < 400 else "rejected"
            _log(f"{o.engine}: NOT delivered (HTTP {status}, {kind}){': ' + detail if detail else ''}")
    return failures


def exit_code_for(outcomes: List[Outcome], undelivered: int, fail_on: Optional[str]) -> int:
    """D5: a finding at or above --fail-on is 1; otherwise anything incomplete (an engine
    gap or an undelivered document) is 2; only a complete, delivered run is 0."""
    if fail_on and fail_on in _SEV_RANK:
        floor = _SEV_RANK[fail_on]
        if any(n and _SEV_RANK[s] >= floor for o in outcomes for s, n in o.counts.items()):
            return EXIT_FINDINGS
    if undelivered or any(not o.complete for o in outcomes):
        return EXIT_INCOMPLETE
    return EXIT_OK


def scm_complete_url(ingest_url: str, run_id: str) -> str:
    """The run's completion route, beside the ingest route ``validate_hub`` built."""
    base = ingest_url[:-len("/ingest")] if ingest_url.endswith("/ingest") else ingest_url
    return f"{base}/scm/runs/{run_id}/complete"


def scm_summary(outcomes: List[Outcome], *, code: int, undelivered: int, complete: bool,
                scanned_sha: str) -> dict:
    """What the hub decides an SCM run's gate from (engine/cnapp_scm.validate_summary):
    each engine's completeness and delivery, the commit actually scanned, and this
    runner's own exit code. Nothing from any document."""
    return {"summary": {
        "complete": bool(complete), "exit_code": int(code), "undelivered": int(undelivered),
        "scanned_sha": scanned_sha or "",
        "engines": [{"engine": o.engine, "lane": o.lane, "complete": bool(o.complete),
                     "posted": bool(o.posted), "reason": (o.reason or "")[:300]}
                    for o in outcomes]}}


def report_scm_run(url: str, summary: dict, *, token: str, workspace_id: Optional[str],
                   cafile: Optional[str], timeout: float,
                   post: Callable[..., Tuple[int, bytes]]) -> bool:
    """POST the completion record once. False (logged, without the request) when the hub
    did not take it: the hub then times the run out, which is never a pass."""
    body = json.dumps(summary, sort_keys=True, separators=(",", ":")).encode("utf-8")
    try:
        status, data = post(url, body, _hub_headers(token, workspace_id), timeout=timeout,
                            cafile=cafile)
    except Exception as e:                             # noqa: BLE001 - never crash on delivery
        reason = getattr(e, "reason", e) if isinstance(e, urllib.error.URLError) else e
        _log(f"scm run: completion not posted: {type(e).__name__}: {str(reason)[:200]}")
        return False
    if not 200 <= status < 300:
        detail = ""
        try:
            detail = str(json.loads(data or b"{}").get("detail") or "")[:200]
        except (ValueError, AttributeError):
            pass
        _log(f"scm run: completion NOT accepted (HTTP {status}){': ' + detail if detail else ''}")
        return False
    concl = ""
    try:
        concl = str(json.loads(data or b"{}").get("conclusion") or "")
    except (ValueError, AttributeError):
        pass
    _log(f"scm run: completion accepted{' (status ' + concl + ')' if concl else ''}")
    return True


def _read_secret_file(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read().strip()


_TRUE = ("1", "true", "yes", "on")
_FALSE = ("", "0", "false", "no", "off")


def parse_bool(value: Optional[str], name: str) -> bool:
    """A boolean setting, strictly: a value that is neither true nor false is a
    configuration error, never quietly false (``OW_OFFLINE=ture`` is not "online")."""
    v = (value or "").strip().lower()
    if v in _TRUE:
        return True
    if v in _FALSE:
        return False
    raise ValueError(f"{name} must be true or false")


def build_parser(environ: Optional[Dict[str, str]] = None) -> argparse.ArgumentParser:
    """The runner's CLI. Every setting a CI wrapper passes also reads an ``OW_*``
    environment variable from ``environ`` (default: the process environment), and an empty
    value means "not set", so a template may pass every setting unconditionally."""
    env = (os.environ if environ is None else environ).get
    ap = argparse.ArgumentParser(
        prog=RUNNER_NAME,
        description="Run pinned OSS engines over source/images and post normalised "
                    "SARIF/CycloneDX to your MonitorCloud hub. Exit 0 complete, 1 findings at "
                    "or above --fail-on, 2 incomplete (never a pass).")
    ap.add_argument("--target", default=env("OW_TARGET"), help="source directory to scan")
    # --image and --image-archive exclude each other, checked in main(): argparse's own
    # exclusion counts an empty value as given and ignores the environment entirely.
    ap.add_argument("--image", default=env("OW_IMAGE"), help="image reference (the engines pull it)")
    ap.add_argument("--image-archive", default=env("OW_IMAGE_ARCHIVE"),
                    help="image tarball from `docker save` (no pull)")
    ap.add_argument("--models", default=env("OW_MODELS"),
                    help="a model or artefact directory (or file) to scan statically for "
                         "model files that execute code on load; give the --target path "
                         "again to scan the source tree's own models")
    ap.add_argument("--engines", default=env("OW_ENGINES") or "",
                    help="comma-separated subset to run")
    ap.add_argument("--skip-engines", default=env("OW_SKIP_ENGINES") or "",
                    help="comma-separated engines to skip")
    ap.add_argument("--hub-url", default=env("OW_HUB_URL"), help="your hub's base URL; HTTPS only")
    ap.add_argument("--account-id", default=env("OW_ACCOUNT"), help="12-digit account id")
    ap.add_argument("--workspace-id", default=env("OW_WORKSPACE"))
    ap.add_argument("--target-resource", default=env("OW_TARGET_RESOURCE"),
                    help="the resource this code/image deploys to (ARN or image ref)")
    ap.add_argument("--repo-uri", default=env("OW_REPO_URI"),
                    help="the repository --target is a checkout of (e.g. https://github.com/"
                         "acme/api); written into every repository engine's SARIF so the hub "
                         "can trace a finding to the image built from it")
    ap.add_argument("--commit", default=env("OW_COMMIT"),
                    help="the full commit id --target is checked out at (40 or 64 hex)")
    ap.add_argument("--ref", default=env("OW_REF"),
                    help="the branch, if remediation should be judged per branch")
    ap.add_argument("--hub-ca-file", default=env("OW_HUB_CA_FILE"),
                    help="PEM CA bundle for a hub behind a private CA (verification is never off)")
    ap.add_argument("--scm-run", default=env("OW_SCM_RUN"),
                    help="the SCM run id the hub passed to this pipeline (scmr-<32 hex>); "
                         "the documents count toward it and a completion record is posted")
    ap.add_argument("--scm-sha", default=env("OW_SCM_SHA"),
                    help="the commit this run scanned (the pipeline's own checkout); the hub "
                         "refuses to call a run of another commit a pass")
    ap.add_argument("--token-file", help="file holding the ingest token (else env OW_TOKEN; "
                                         "never pass the token on the command line)")
    ap.add_argument("--secret-salt-file", help="file holding the dedup salt (else env OW_SECRET_SALT)")
    ap.add_argument("--out", default=env("OW_OUT"),
                    help="also write every normalised document and summary.json here")
    ap.add_argument("--fail-on", default=(env("OW_FAIL_ON") or "none").upper(),
                    choices=list(SEVERITIES) + ["NONE"], type=str.upper)
    ap.add_argument("--offline", nargs="?", const="true", default=env("OW_OFFLINE") or "false",
                    metavar="BOOL",
                    help="no engine fetches anything (Trivy uses the database already in its "
                         "cache); --offline alone means true")
    ap.add_argument("--engine-timeout", type=int, default=DEFAULT_ENGINE_TIMEOUT)
    ap.add_argument("--post-timeout", type=float, default=60.0)
    ap.add_argument("--opengrep-rules", action="append",
                    default=[p for p in (env("OW_OPENGREP_RULES") or "").split(os.pathsep)
                             if p.strip()],
                    help="an additional Opengrep rules file or directory (yours); "
                         "OW_OPENGREP_RULES takes a colon-separated list")
    ap.add_argument("--trivy-db-repository", default=env("OW_TRIVY_DB_REPOSITORY"),
                    help="mirror for Trivy's vulnerability database")
    ap.add_argument("--trivy-cache-dir", default=env("OW_TRIVY_CACHE_DIR"),
                    help="Trivy's cache directory (with --offline: the place that holds the "
                         "database you copied in)")
    ap.add_argument("--rules-dir", default=env("OW_RULES_DIR") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "rules"))
    ap.add_argument("--list-engines", action="store_true")
    ap.add_argument("--version", action="version", version=f"{RUNNER_NAME} {RUNNER_VERSION}")
    return ap


def main(argv: Optional[Sequence[str]] = None, *,
         execute: Callable[..., ExecResult] = _default_exec,
         post: Callable[..., Tuple[int, bytes]] = _default_post,
         environ: Optional[Dict[str, str]] = None) -> int:
    environ = dict(os.environ if environ is None else environ)
    args = build_parser(environ).parse_args(argv)
    if args.list_engines:
        for e in ENGINES:
            print(f"{e.name:20} {e.mode:6} {e.tool:26} {e.lane}")
        return EXIT_OK

    # ── configuration: everything is validated BEFORE any engine runs ──────────────────
    try:
        # Values that arrived through the environment never met argparse's checks.
        if args.fail_on not in (*SEVERITIES, "NONE"):
            raise ValueError("--fail-on / OW_FAIL_ON must be one of "
                             f"{', '.join(SEVERITIES)} or NONE: an unreadable gate is not "
                             "'no gate'")
        offline = parse_bool(args.offline, "--offline / OW_OFFLINE")
        runner_image = environ.get("OW_RUNNER_IMAGE") or ""    # not stripped: "x\n" is not a pin
        if runner_image and not PINNED_IMAGE.match(runner_image):
            raise ValueError("OW_RUNNER_IMAGE (the image this run was started from) is not "
                             "pinned by digest (name@sha256:<64 hex>): a tag can be "
                             "changed to point to another image")
        only = [x.strip() for x in args.engines.split(",") if x.strip()]
        skip = [x.strip() for x in args.skip_engines.split(",") if x.strip()]
        if args.target and not os.path.isdir(args.target):
            raise ValueError(f"--target {args.target} is not a directory")
        if args.image and args.image_archive:
            raise ValueError("give --image or --image-archive, not both")
        if args.image_archive and not os.path.isfile(args.image_archive):
            raise ValueError(f"--image-archive {args.image_archive} is not a file")
        if args.models and not os.path.exists(args.models):
            raise ValueError(f"--models {args.models} does not exist")
        own_rules = tuple(os.path.abspath(p) for p in args.opengrep_rules if p and p.strip())
        for p in own_rules:
            if not os.path.exists(p):
                raise ValueError(f"--opengrep-rules {p} does not exist")
        if args.trivy_cache_dir and not os.path.isdir(args.trivy_cache_dir):
            raise ValueError(f"--trivy-cache-dir {args.trivy_cache_dir} is not a directory")
        image = bool(args.image or args.image_archive)
        if not args.target and not image and not args.models:
            raise ValueError("nothing to scan: give --target, --image/--image-archive "
                             "and/or --models")
        specs = select_engines(args.target, image, only, skip, args.models)
        if not specs:
            raise ValueError("no engine selected: a run that scans nothing is not a pass")
        if args.commit and not _COMMIT_RE.match(args.commit.strip()):
            raise ValueError("--commit must be a full commit id (40 or 64 hex characters). "
                             "A branch, a tag or a short SHA names something that can change")
        if (args.commit or args.ref) and not args.repo_uri:
            raise ValueError("--commit and --ref need --repo-uri: a commit alone names no code")
        if args.repo_uri and not args.target:
            raise ValueError("--repo-uri names the repository --target is a checkout of; "
                             "give --target")
        url = None
        token = ""
        if args.hub_url:
            token = _read_secret_file(args.token_file) if args.token_file else \
                (environ.get("OW_TOKEN") or "").strip()
            url = validate_hub(args.hub_url, args.account_id or "", args.workspace_id, token)
            if args.hub_ca_file and not os.path.isfile(args.hub_ca_file):
                raise ValueError(f"--hub-ca-file {args.hub_ca_file} is not a file")
        elif not args.out:
            raise ValueError("nowhere to deliver: give --hub-url (and OW_TOKEN) or --out")
        scm_run = (args.scm_run or "").strip()
        scm_sha = (args.scm_sha or "").strip().lower()
        if scm_run:
            if unresolved_reference(scm_run):
                raise ValueError("OW_SCM_RUN is an unresolved CI variable reference: the "
                                 "pipeline was not started by the hub's dispatch")
            if not SCM_RUN_RE.match(scm_run):
                raise ValueError("--scm-run / OW_SCM_RUN is not a MonitorCloud run id "
                                 "(scmr-<32 hex>)")
            if not url:
                raise ValueError("--scm-run needs --hub-url: the run reports to the hub")
        if scm_sha and (unresolved_reference(scm_sha) or not _SHA_RE.match(scm_sha)):
            raise ValueError("--scm-sha / OW_SCM_SHA is not a commit id")
        if args.out:
            # Checked now, not after every engine has run: an unwritable --out found at the
            # end raised past main() and Python exits 1 on a traceback, which a pipeline
            # reads as "findings".
            os.makedirs(args.out, exist_ok=True)
            if not os.access(args.out, os.W_OK):
                raise ValueError(f"--out {args.out} is not writable")
        salt_raw = _read_secret_file(args.secret_salt_file) if args.secret_salt_file else \
            (environ.get("OW_SECRET_SALT") or "")
        if unresolved_reference(salt_raw):
            # A literal "$(OW_SECRET_SALT)" is the same public salt in every pipeline that
            # lost its variable: anyone could test a guess against the fingerprints.
            raise ValueError("the secret salt is an unresolved CI variable reference: the "
                             "secret was not found in your CI's secret store")
        salt, salt_scope = (salt_raw.encode("utf-8"), "salt") if salt_raw else \
            (_secrets.token_bytes(32), "run")
    except (ValueError, OSError) as e:
        _log(f"configuration error: {e}")
        return EXIT_INCOMPLETE
    if salt_scope == "run":
        _log("no OW_SECRET_SALT: secret fingerprints dedup within this run only")

    # Engines run in the work directory (_default_exec), so every path they are handed is
    # made absolute here, against the directory the runner was started in.
    def _abs(p: Optional[str]) -> Optional[str]:
        return os.path.abspath(p) if p else None

    target = _abs(args.target)
    work = tempfile.mkdtemp(prefix="overwatch-scan-")
    os.chmod(work, 0o700)
    ctx = RunContext(target=target, image=args.image or None,
                     image_archive=_abs(args.image_archive),
                     work=work, rules_dir=os.path.abspath(args.rules_dir), offline=offline,
                     timeout=max(30, args.engine_timeout),
                     extra_opengrep_rules=own_rules,
                     trivy_db_repository=args.trivy_db_repository or None,
                     trivy_cache_dir=_abs(args.trivy_cache_dir),
                     auditor=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                          "cnapp_pipeline_audit.py"),
                     models=os.path.abspath(args.models) if args.models else None,
                     modelscan=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                            "cnapp_modelscan.py"))
    known = KnownSecrets()
    versions = read_engine_versions()
    env = engine_env(environ)
    outcomes: List[Outcome] = []
    try:
        for spec in specs:
            t0 = time.monotonic()
            try:
                o = run_engine(spec, ctx, salt=salt, salt_scope=salt_scope, known=known,
                               execute=execute, env=env, versions=versions)
            except Exception as e:                     # noqa: BLE001 - a gap, never a crash:
                # an uncaught exception exits 1, which a pipeline reads as "findings"
                reason = f"the runner failed on this engine ({type(e).__name__})"
                o = Outcome(spec.name, spec.tool, spec.lane,
                            gap_sarif(spec.name, spec.tool, "", reason), False, reason)
            outcomes.append(o)
            state = "complete" if o.complete else f"INCOMPLETE ({o.reason})"
            _log(f"{spec.name}: {state} in {time.monotonic() - t0:.1f}s")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    reconcile_secret_outcomes(outcomes, salt_scope)
    if args.repo_uri:
        repo_uri = clean_repo_uri(args.repo_uri)
        n = stamp_provenance(outcomes, repo_uri,
                             (args.commit or "").strip() or None, (args.ref or "").strip() or None)
        _log(f"{n} SARIF run(s) name {repo_uri}"
             + (f" at {args.commit.strip().lower()[:12]}" if args.commit else
                " with no commit: findings cannot be traced to a build"))
    for n in finalise_documents(outcomes, known):
        _log(n)

    # A document the operator asked for on disk and did not get is as undelivered as one
    # the hub refused: both make the run incomplete.
    unwritten = 0
    if args.out:
        try:
            os.makedirs(args.out, exist_ok=True)
            for o in outcomes:
                ext = "cdx.json" if o.doc.get("bomFormat") else "sarif.json"
                with open(os.path.join(args.out, f"{o.engine}.{ext}"), "w",
                          encoding="utf-8") as fh:
                    json.dump(o.doc, fh, indent=1)
        except OSError as e:
            unwritten = 1
            _log(f"--out: the documents could not be written ({type(e).__name__})")

    undelivered = 0
    if url:
        undelivered = deliver(outcomes, url=url, token=token, workspace_id=args.workspace_id,
                              target_resource=args.target_resource, cafile=args.hub_ca_file,
                              timeout=args.post_timeout, post=post, scm_run=scm_run or None)
    fail_on = None if args.fail_on == "NONE" else args.fail_on
    code = exit_code_for(outcomes, undelivered + unwritten, fail_on)
    if url and scm_run:
        # The completion record says what this run was, before it knows whether the hub
        # took it; a completion the hub did not take is one more thing undelivered.
        done = all(o.complete for o in outcomes) and not undelivered and not unwritten
        if not report_scm_run(scm_complete_url(url, scm_run),
                              scm_summary(outcomes, code=code, undelivered=undelivered,
                                          complete=done, scanned_sha=scm_sha),
                              token=token, workspace_id=args.workspace_id,
                              cafile=args.hub_ca_file, timeout=args.post_timeout, post=post):
            undelivered += 1
            code = exit_code_for(outcomes, undelivered + unwritten, fail_on)
    summary = {
        "runner": f"{RUNNER_NAME}/{RUNNER_VERSION}", "exit_code": code,
        "complete": all(o.complete for o in outcomes) and not undelivered and not unwritten,
        "engines": [{"engine": o.engine, "tool": o.tool, "lane": o.lane, "complete": o.complete,
                     "reason": o.reason, "findings": o.counts, "posted": o.posted,
                     "http_status": o.http_status} for o in outcomes],
    }
    if args.out and not unwritten:
        try:
            with open(os.path.join(args.out, "summary.json"), "w", encoding="utf-8") as fh:
                json.dump(summary, fh, indent=1)
        except OSError as e:
            _log(f"--out: summary.json could not be written ({type(e).__name__})")
            if code == EXIT_OK:
                code = summary["exit_code"] = EXIT_INCOMPLETE
                summary["complete"] = False
    print(json.dumps(summary, indent=1))
    verdict = {0: "complete", 1: f"findings at or above {fail_on}",
               2: "INCOMPLETE — not a pass"}[code]
    _log(f"exit {code}: {verdict}")
    return code


def cli(argv: Optional[Sequence[str]] = None) -> int:
    """The process entry point. Python's exit status for an uncaught exception is 1, which
    a pipeline reads as "findings at or above --fail-on"; a failure the runner did not
    anticipate is an incomplete run, exit 2 (D5). argparse's own usage errors already exit 2.
    """
    try:
        return main(argv)
    except Exception as e:                             # noqa: BLE001 - see the docstring
        _log(f"internal error ({type(e).__name__}): the run is INCOMPLETE, not a pass")
        return EXIT_INCOMPLETE


if __name__ == "__main__":                            # pragma: no cover
    sys.exit(cli())
