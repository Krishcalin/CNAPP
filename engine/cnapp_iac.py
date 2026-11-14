#!/usr/bin/env python3
"""cnapp_iac.py — multi-cloud IaC static analysis (AccuKnox parity P1.3).

The IaC gate (``aws_offline_scanner``) judged AWS Terraform and CloudFormation. This module
is what it now hands every OTHER infrastructure file to: Terraform for the ``azurerm``,
``google``, ``kubernetes`` and ``helm`` providers, Azure Resource Manager templates,
Kubernetes manifests (including the rendered output of Helm and Kustomize), and
Dockerfiles.

SHIFT-LEFT PARITY, NOT A SECOND RULEBOOK
----------------------------------------
Where a live check already decides a control, the IaC check reports THAT control's id and
runs THAT check's own decision function. ``cnapp_iac_azure`` turns an ``azurerm_*`` block or
an ARM resource into the ``ResourceRecord`` Resource Graph would hold for it and calls the
``AZ-*`` function; ``cnapp_iac_gcp`` builds the Cloud Asset Inventory record a ``google_*``
block will become and calls the ``GCP-*`` function; ``cnapp_iac_k8s`` hands a workload's pod
template to ``k8s_core``, the functions behind ``K8S-*``. So a storage account that will be
created with anonymous blob access is ``AZ-STG-01`` in the pull request and ``AZ-STG-01`` in
the live scan a week later, decided by the same lines of code, with the same severity and
the same compliance citations (taken from the live check's declaration, never restated
here: a CIS number this module printed and the live mapping did not hold would be a
citation nobody verified). A check with no live counterpart (Dockerfile hygiene, an
unpinned image) carries an ``IAC-`` id of its own and says so.

THE THREE OUTCOMES, AND WHY THERE IS NO PASS ROW
------------------------------------------------
  * ``FAIL``  the file, as written, deploys the misconfiguration.
  * ``OPEN``  not established. The check needed a value the file does not fix: a
    variable (its default is overridable), a reference into another module, a
    ``dynamic`` block, an ARM ``parameters()`` expression, a setting whose provider
    default changed between major versions. Reported, never gated, never counted clean.
  * a **coverage gap**, which is about the FILE: it could not be parsed, or it is a format
    this module recognises and does not evaluate (Bicep source, an unrendered Helm chart,
    a Kustomize overlay, an Ansible playbook, Terraform JSON). The gate turns any gap into
    an incomplete evaluation (``aws_guardrail`` PARTIAL): an evaluation that did not
    happen is never a pass (D5).

How "not established" is detected is mechanical rather than a judgement per check: every
unevaluated value is an ``aws_codetocloud.Unresolved``, the record handed to a live check
is wrapped so that READING one is recorded (``track``), and a verdict that read one is
``OPEN`` whatever it said. A value nobody read cannot change a verdict, so it does not
make one OPEN.

NOT DONE HERE, AND SAID SO
--------------------------
  * Helm and Kustomize are not run. Shelling out to them would execute customer-supplied
    templates and plugins in the gate. Pass the rendered output (``helm template … >
    rendered.yaml``, ``kustomize build … > rendered.yaml``) and it is scanned as manifests;
    the chart or overlay itself is a coverage gap.
  * Bicep is not parsed (it is not JSON). Compile it (``az bicep build``) and the ARM output
    is scanned; the ``.bicep`` source is a coverage gap.
  * A remote chart (``helm_release``) or module is not fetched (zero egress). It is noted.

Stdlib, PyYAML optional (YAML formats are gaps without it). No network, no shell: it reads
only the files it is handed, and the format modules it calls are pure.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from engine import aws_checkdef
from engine.aws_codetocloud import (HclError, TfBlock, Unresolved, parse_tf, tf_reference)

FAIL = "FAIL"
OPEN = "OPEN"

TERRAFORM, ARM, KUBERNETES, DOCKERFILE = "terraform", "arm", "kubernetes", "dockerfile"
FORMATS = (TERRAFORM, ARM, KUBERNETES, DOCKERFILE)
#: Recognised and NOT evaluated: each is a coverage gap, never a clean file.
GAP_FORMATS = ("bicep", "helm", "kustomize", "ansible", "terraform-json")

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
MAX_BYTES = 5_000_000



# ═══════════════════════════════════════════════════════════════════════════════
#  The registry
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass(frozen=True)
class IacCheck:
    """One IaC check: the control it reports (``id``), on one format."""
    id: str
    fmt: str
    title: str
    severity: str
    #: the live check this one decides ahead of deploy, or None for an ``IAC-`` check
    shifts_left_of: Optional[str]
    provider: str                 # azure | gcp | kubernetes | container
    compliance: Mapping[str, str] = field(default_factory=dict)
    remediation: str = ""
    risk: str = ""
    cwe: str = ""

    @property
    def key(self) -> str:
        return f"{self.fmt}:{self.id}"


CHECKS: Dict[str, IacCheck] = {}


def define(fmt: str, cid: str, title: str, *, provider: str,
           live: Optional[aws_checkdef.CheckDef] = None, severity: str = "", cwe: str = "",
           remediation: str = "", risk: str = "") -> IacCheck:
    """Register an IaC check. A shift-left check passes the live check's declaration
    (``live``, taken from the live module's ``DEFS``) and takes its severity, compliance,
    remediation and risk from it; it may not restate them, so the two cannot drift. An
    ``IAC-`` check states its own and carries no compliance citation (it has no mapping
    that holds one)."""
    if fmt not in FORMATS:
        raise ValueError(f"{cid}: unknown format {fmt!r}")
    if live is not None:
        if live.id != cid or live.provider != provider:
            raise ValueError(f"{cid}: the live declaration given is {live.provider} {live.id}")
        d = live
        chk = IacCheck(cid, fmt, title, d.severity, cid, provider, dict(d.compliance),
                       d.remediation, d.risk, cwe)
    else:
        if not cid.startswith("IAC-"):
            raise ValueError(f"{cid}: a check with no live counterpart carries an IAC- id")
        if severity not in SEVERITIES:
            raise ValueError(f"{cid}: severity {severity!r}")
        chk = IacCheck(cid, fmt, title, severity, None, provider, {}, remediation, risk, cwe)
    if chk.key in CHECKS:
        raise ValueError(f"{chk.key} is declared twice")
    CHECKS[chk.key] = chk
    return chk


# ═══════════════════════════════════════════════════════════════════════════════
#  Results
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass(frozen=True)
class IacResult:
    status: str                   # FAIL | OPEN
    check_id: str
    fmt: str
    file: str
    line: int
    resource: str                 # azurerm_storage_account.sa / Deployment/web / stage 0
    message: str

    @property
    def check(self) -> IacCheck:
        return CHECKS[f"{self.fmt}:{self.check_id}"]


@dataclass(frozen=True)
class Gap:
    """A file that was recognised and not evaluated, and why."""
    file: str
    fmt: str
    reason: str


@dataclass
class IacReport:
    results: List[IacResult] = field(default_factory=list)
    gaps: List[Gap] = field(default_factory=list)
    #: files evaluated in full or in part, by format
    evaluated: Dict[str, str] = field(default_factory=dict)
    #: what was deliberately not fetched (a remote chart, a remote module)
    notes: List[str] = field(default_factory=list)

    def fails(self) -> List[IacResult]:
        return [r for r in self.results if r.status == FAIL]

    def open(self) -> List[IacResult]:
        return [r for r in self.results if r.status == OPEN]

    def to_dict(self) -> dict:
        return {
            "results": [dict(status=r.status, check_id=r.check_id, format=r.fmt, file=r.file,
                             line=r.line, resource=r.resource, message=r.message,
                             severity=r.check.severity, shifts_left_of=r.check.shifts_left_of)
                        for r in self.results],
            "coverage_gaps": [dict(file=g.file, format=g.fmt, reason=g.reason)
                              for g in self.gaps],
            "evaluated": dict(sorted(self.evaluated.items())),
            "notes": list(self.notes),
        }


class Sink:
    """Where a format module reports. Deduplicates (the same check on the same resource
    once) and keeps OPEN from shadowing a FAIL on the same row."""

    def __init__(self, report: IacReport):
        self.report = report
        self._seen: Dict[tuple, int] = {}

    def add(self, status: str, fmt: str, cid: str, file: str, line: int, resource: str,
            message: str) -> None:
        if f"{fmt}:{cid}" not in CHECKS:
            raise KeyError(f"{fmt}:{cid} is reported but never declared")
        key = (fmt, cid, file, resource)
        r = IacResult(status, cid, fmt, file, int(line or 1), resource, message)
        if key in self._seen:
            i = self._seen[key]
            if self.report.results[i].status == OPEN and status == FAIL:
                self.report.results[i] = r
            return
        self._seen[key] = len(self.report.results)
        self.report.results.append(r)

    def verdict(self, fmt: str, cid: str, file: str, line: int, resource: str,
                got: Optional[Tuple[str, str]], touched: Sequence[str] = ()) -> None:
        """Report a live check's verdict: FAIL as FAIL, WARN as not established, and any
        verdict that read an unresolved value as not established (naming the value)."""
        if touched:
            # whatever the verdict (or the exception it raised), it read a value the
            # file does not fix
            self.add(OPEN, fmt, cid, file, line, resource,
                     f"not established: depends on {_show(touched[0])}")
            return
        if got is None:
            return
        status, msg = got[0], got[1]
        if status == "FAIL":
            self.add(FAIL, fmt, cid, file, line, resource, _iac_words(msg))
        elif status == "WARN":
            self.add(OPEN, fmt, cid, file, line, resource,
                     "not established: " + _iac_words(msg))

    def gap(self, file: str, fmt: str, reason: str) -> None:
        g = Gap(file, fmt, reason)
        if g not in self.report.gaps:
            self.report.gaps.append(g)

    def note(self, file: str, text: str) -> None:
        """Something deliberately not fetched (a remote chart or module)."""
        if text not in self.report.notes:
            self.report.notes.append(text)


class _Filtered(Sink):
    """A sink that drops what is reported on context-only files (a scanned file's
    siblings, read so that its module is whole)."""

    def __init__(self, inner: Sink, drop: set):
        self.inner, self.drop = inner, drop
        self.report = inner.report

    def add(self, status, fmt, cid, file, line, resource, message) -> None:
        if os.path.normpath(file) not in self.drop:
            self.inner.add(status, fmt, cid, file, line, resource, message)

    def gap(self, file, fmt, reason) -> None:
        if os.path.normpath(file) not in self.drop:
            self.inner.gap(file, fmt, reason)

    def note(self, file, text) -> None:
        if os.path.normpath(file) not in self.drop:
            self.inner.note(file, text)


def _show(v) -> str:
    t = " ".join(str(v).split())
    return t if len(t) <= 80 else t[:77] + "..."


def _iac_words(msg: str) -> str:
    """A live message read against a file instead of an inventory."""
    return (str(msg).replace("NOT EVALUATED — ", "")
            .replace("Resource Graph did not report", "the file does not set")
            .replace("not stated by Cloud Asset Inventory", "not set in the file")
            .replace(" not stated", " not set in the file"))


# ═══════════════════════════════════════════════════════════════════════════════
#  Reading an unresolved value is recorded (the mechanical "not established")
# ═══════════════════════════════════════════════════════════════════════════════
class _TDict(dict):
    """A dict whose reads of an ``Unresolved`` value are recorded in ``touched``."""
    __slots__ = ("touched",)

    def __getitem__(self, k):
        v = dict.__getitem__(self, k)
        if isinstance(v, Unresolved):
            self.touched.append(v)
        return v

    def get(self, k, default=None):
        return self[k] if k in self else default

    def items(self):
        return [(k, self[k]) for k in dict.keys(self)]

    def values(self):
        return [self[k] for k in dict.keys(self)]


class _TList(list):
    __slots__ = ("touched",)

    def _mark(self, v):
        if isinstance(v, Unresolved):
            self.touched.append(v)
        return v

    def __iter__(self):
        for v in list.__iter__(self):
            yield self._mark(v)

    def __getitem__(self, i):
        v = list.__getitem__(self, i)
        if isinstance(i, slice):
            return [self._mark(x) for x in v]
        return self._mark(v)


def track(obj, touched: list):
    """``obj`` with every nested dict and list wrapped so that reading an Unresolved
    value anywhere in it appends that value to ``touched``."""
    if isinstance(obj, Unresolved):
        return obj
    if isinstance(obj, Mapping):
        d = _TDict({k: track(v, touched) for k, v in obj.items()})
        d.touched = touched
        return d
    if isinstance(obj, (list, tuple)):
        lst = _TList(track(v, touched) for v in obj)
        lst.touched = touched
        return lst
    return obj


def run_live(fn: Callable, *args) -> Tuple[Optional[Tuple[str, str]], List[str], str]:
    """Call a live check over tracked inputs: (verdict, the unresolved values it read,
    an error). A check that raised after reading an unresolved value is not established;
    one that raised without reading any is reported as an error (a gap), never silenced."""
    touched: List[str] = []
    wrapped = [track(a, touched) if isinstance(a, (Mapping, list)) else a for a in args]
    try:
        got = fn(*wrapped)
    except Exception as e:                              # noqa: BLE001
        if touched:
            return None, touched, ""
        return None, [], f"{type(e).__name__}: {e}"
    return got, touched, ""


def track_record(record, touched: list):
    """A ResourceRecord / AssetRecord with its mappings tracked (dataclass ``replace``)."""
    from dataclasses import fields, replace
    changes = {}
    for f in fields(record):
        v = getattr(record, f.name)
        if isinstance(v, (Mapping, list)) and not isinstance(v, Unresolved):
            changes[f.name] = track(v, touched)
    return replace(record, **changes)


def run_record(fn: Callable, record, *extra):
    """``run_live`` for a check that takes a record (``fn(record)`` or
    ``fn(ctx, record)`` with ``extra`` before it)."""
    touched: List[str] = []
    rec = track_record(record, touched)
    try:
        got = fn(*extra, rec)
    except Exception as e:                              # noqa: BLE001
        if touched:
            return None, touched, ""
        return None, [], f"{type(e).__name__}: {e}"
    return got, touched, ""


# ═══════════════════════════════════════════════════════════════════════════════
#  Terraform: a module is a directory
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass(frozen=True)
class TfResource:
    type: str
    name: str
    body: Mapping
    file: str
    line: int

    @property
    def address(self) -> str:
        return f"{self.type}.{self.name}"


class TfModule:
    """Every block of one directory's ``.tf`` files, as Terraform reads them: one module."""

    def __init__(self, directory: str, blocks: Sequence[TfBlock]):
        self.directory = directory
        self.blocks = list(blocks)
        # A resource with a literal ``count = 0`` or an empty literal ``for_each`` is never
        # created, so nothing about it can be deployed wrong. One whose count is an
        # expression may be, and is judged as written.
        self.resources: List[TfResource] = [
            TfResource(b.labels[0], b.labels[1], b.body, b.file, b.line)
            for b in self.blocks if b.kind == "resource" and len(b.labels) == 2
            and not _never_created(b.body)]
        self.data: Dict[Tuple[str, str], Mapping] = {
            (b.labels[0], b.labels[1]): b.body
            for b in self.blocks if b.kind == "data" and len(b.labels) == 2}
        self.locals: Dict[str, object] = {}
        for b in self.blocks:
            if b.kind == "locals":
                for k, v in b.body.items():
                    self.locals[k] = v
        self._by_addr = {(r.type, r.name): r for r in self.resources}

    def of_type(self, *types: str) -> List[TfResource]:
        return [r for r in self.resources if r.type in types]

    def get(self, rtype: str, name: str) -> Optional[TfResource]:
        return self._by_addr.get((rtype, name))

    def resolve(self, v, _depth: int = 0):
        """``local.x`` replaced by its value when that value is a literal (locals cannot
        be overridden, unlike a variable's default); everything else unchanged."""
        if _depth > 8:
            return v
        if isinstance(v, Unresolved):
            m = re.fullmatch(r"local\.([A-Za-z_][A-Za-z0-9_\-]*)", str(v).strip())
            if m and m.group(1) in self.locals:
                return self.resolve(self.locals[m.group(1)], _depth + 1)
            return v
        if isinstance(v, Mapping):
            return {k: self.resolve(x, _depth + 1) for k, x in v.items()}
        if isinstance(v, list):
            return type(v)(self.resolve(x, _depth + 1) for x in v)
        return v

    def links(self, holder: TfResource, attrs: Sequence[str], target: TfResource) -> str:
        """Whether ``holder`` points at ``target`` through any of ``attrs``: "yes", "no",
        or "unknown" (the attribute is an expression this module cannot follow)."""
        verdict = "no"
        for a in attrs:
            v = holder.body.get(a)
            if v is None:
                continue
            v = self.resolve(v)
            ref = tf_reference(v)
            if ref is not None:
                if (ref[0], ref[1]) == (target.type, target.name):
                    return "yes"
                if self.get(ref[0], ref[1]) is None and ref[0] == target.type:
                    verdict = "unknown"
                continue
            if isinstance(v, Unresolved):
                verdict = "unknown"
                continue
            name = self.resolve(target.body.get("name"))
            if isinstance(name, str) and not isinstance(name, Unresolved) and \
                    str(v).rsplit("/", 1)[-1] == name:
                return "yes"
        return verdict

    def provider_major(self, provider: str) -> Optional[int]:
        """The provider's major version when ``required_providers`` pins exactly one
        (``~> 3.0``, ``3.110.0``, ``>= 4.0, < 5.0``); None when it is absent or open."""
        for b in self.blocks:
            if b.kind != "terraform":
                continue
            for rp in b.body.get("required_providers") or []:
                spec = rp.get(provider) if isinstance(rp, Mapping) else None
                ver = spec.get("version") if isinstance(spec, Mapping) else spec
                if not isinstance(ver, str) or isinstance(ver, Unresolved):
                    continue
                majors = {int(m) for m in re.findall(r"(?:~>|=|^|,)\s*(\d+)\.", ver)}
                lower = re.findall(r"(?<!~)>=?\s*(\d+)\.", ver)
                upper = re.findall(r"<\s*(\d+)\.", ver)
                if lower and upper and int(upper[0]) == int(lower[0]) + 1:
                    majors = {int(lower[0])}
                elif lower and not upper:
                    return None
                if len(majors) == 1:
                    return majors.pop()
        return None


def _never_created(body: Mapping) -> bool:
    count, each = body.get("count"), body.get("for_each")
    if isinstance(count, int) and not isinstance(count, bool) and count == 0:
        return True
    return (isinstance(each, (list, dict)) and not isinstance(each, Unresolved)
            and len(each) == 0)


def first_block(body: Mapping, name: str):
    """The first nested block called ``name``: a dict, None when absent, or the
    Unresolved marker of a ``dynamic`` block."""
    v = body.get(name)
    if isinstance(v, Unresolved):
        return v
    if isinstance(v, list) and v:
        return v[0] if isinstance(v[0], Mapping) else None
    return None


def blocks(body: Mapping, name: str):
    """Every nested block called ``name`` (a list), or the Unresolved marker."""
    v = body.get(name)
    if isinstance(v, Unresolved):
        return v
    return [b for b in (v or []) if isinstance(b, Mapping)] if isinstance(v, list) else []


# ═══════════════════════════════════════════════════════════════════════════════
#  Classification
# ═══════════════════════════════════════════════════════════════════════════════
_DOCKERFILE = re.compile(r"^(dockerfile|containerfile)([._-].*)?$|.*\.(dockerfile|containerfile)$",
                         re.IGNORECASE)
_ARM_SCHEMA = re.compile(r"deploymenttemplate\.json", re.IGNORECASE)
_ARM_PARAMS = re.compile(r"deploymentparameters\.json", re.IGNORECASE)
#: a Go-template action, not GitHub Actions' ``${{ }}`` and not a shell ``${VAR}``
_GO_TEMPLATE = re.compile(r"(?<![$\w])\{\{-?\s*[.$\w(\"/]")
_K8S_TEXT = re.compile(r"(?m)^\s*apiVersion\s*:.*$[\s\S]*^\s*kind\s*:|^\s*kind\s*:.*$[\s\S]*^\s*apiVersion\s*:")
_KUSTOMIZATION = {"kustomization.yaml", "kustomization.yml", "kustomization"}
_YAML_ALIAS = re.compile(r"(?<![\w*&\"'])\*[A-Za-z0-9_\-]+")
MAX_YAML_ALIASES = 64


def is_dockerfile(path: str) -> bool:
    return bool(_DOCKERFILE.match(os.path.basename(path)))


def _yaml():
    try:
        import yaml
        return yaml
    except Exception:                                   # noqa: BLE001
        return None


def load_yaml_docs(text: str):
    """[(document, first line)], or raises ValueError. Line numbers come from PyYAML's
    composer, so a finding points at the document it is about."""
    yaml = _yaml()
    if yaml is None:
        raise RuntimeError("PyYAML is not installed")
    docs = []
    loader = yaml.SafeLoader(text)
    try:
        while loader.check_node():
            node = loader.get_node()
            line = (node.start_mark.line + 1) if node is not None else 1
            docs.append((loader.construct_document(node), line))
    except yaml.YAMLError as e:
        raise ValueError(str(e).splitlines()[0] if str(e) else "YAML error") from e
    finally:
        loader.dispose()
    return docs


def _is_k8s(doc) -> bool:
    return isinstance(doc, Mapping) and isinstance(doc.get("apiVersion"), str) and \
        isinstance(doc.get("kind"), str)


def _is_playbook(doc) -> bool:
    return isinstance(doc, list) and bool(doc) and all(isinstance(p, Mapping) for p in doc) \
        and any("hosts" in p and ({"tasks", "roles", "pre_tasks", "post_tasks", "handlers"}
                                  & set(p)) or "import_playbook" in p for p in doc)


def _has_template(obj, _depth: int = 0) -> bool:
    if _depth > 40:
        return False
    if isinstance(obj, str):
        return bool(_GO_TEMPLATE.search(obj))
    if isinstance(obj, Mapping):
        return any(_has_template(k, _depth + 1) or _has_template(v, _depth + 1)
                   for k, v in obj.items())
    if isinstance(obj, list):
        return any(_has_template(v, _depth + 1) for v in obj)
    return False


def _rel(path: str, root: str) -> str:
    if root:
        try:
            r = os.path.relpath(path, root)
            if not r.startswith(".."):
                return r.replace("\\", "/")
        except ValueError:
            pass
    return path.replace("\\", "/")


# ═══════════════════════════════════════════════════════════════════════════════
#  Orchestration
# ═══════════════════════════════════════════════════════════════════════════════
def _guarded(sink: Sink, file: str, fmt: str, fn: Callable, *args) -> None:
    """Run one format module over one input. A defect in it (an input shape it did not
    expect) leaves that input UNJUDGED -- a coverage gap that makes the gate incomplete --
    rather than failing the whole scan or, worse, reading as clean."""
    try:
        fn(*args)
    except Exception as e:                              # noqa: BLE001
        sink.gap(file, fmt, f"internal error while evaluating ({type(e).__name__}: {e}); "
                 f"not judged")


def _read(path: str, sink: Sink, fmt: str) -> Optional[str]:
    try:
        if os.path.getsize(path) > MAX_BYTES:
            sink.gap(path, fmt, f"larger than {MAX_BYTES} bytes; not read")
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError as e:
        sink.gap(path, fmt, f"could not be read: {e.strerror or e}")
        return None


def scan_files(paths: Iterable[str], *, root: str = "", handled: Iterable[str] = (),
               excluded: Iterable[str] = ()) -> IacReport:
    """Evaluate every IaC file in ``paths`` that is not already ``handled`` (the
    CloudFormation templates the AWS scanner parsed). Findings are reported on ``paths``
    only; a Terraform file's sibling ``.tf`` files are also READ, as its module, unless the
    operator ``excluded`` them."""
    from engine import cnapp_iac_azure, cnapp_iac_docker, cnapp_iac_gcp, cnapp_iac_k8s

    report = IacReport()
    sink = Sink(report)
    skip = {os.path.normpath(p) for p in excluded}
    done = {os.path.normpath(p) for p in handled}
    paths = sorted({os.path.normpath(p) for p in paths} - done)

    charts = sorted({os.path.dirname(p) for p in paths
                     if os.path.basename(p) == "Chart.yaml"})
    kustomize_dirs, patch_files = _kustomizations(paths, sink)

    def in_chart(p: str) -> Optional[str]:
        for c in charts:
            if p.startswith(c + os.sep):
                return c
        return None

    tf_dirs: Dict[str, List[str]] = {}
    manifests: List[Tuple[str, Mapping, int]] = []
    for p in paths:
        base = os.path.basename(p)
        low = base.lower()
        chart = in_chart(p)
        if chart is not None:
            continue                                     # the chart is one gap, below
        if p in patch_files or low in _KUSTOMIZATION:
            continue                                     # the overlay is one gap
        if low.endswith(".tf.json"):
            sink.gap(p, "terraform-json", "Terraform JSON syntax is not parsed; the HCL "
                     "form of the same configuration is")
        elif low.endswith(".tf"):
            tf_dirs.setdefault(os.path.dirname(p), []).append(p)
        elif low.endswith((".bicep", ".bicepparam")):
            sink.gap(p, "bicep", "Bicep source is not parsed; compile it with "
                     "'az bicep build' and the ARM template it produces is scanned")
        elif is_dockerfile(p):
            text = _read(p, sink, DOCKERFILE)
            if text is not None:
                report.evaluated[p] = DOCKERFILE
                _guarded(sink, p, DOCKERFILE, cnapp_iac_docker.evaluate, p, text, sink)
        elif low.endswith((".yaml", ".yml", ".json")):
            _structured(p, sink, manifests, cnapp_iac_azure)

    for c in charts:
        n = sum(1 for p in paths if p.startswith(os.path.join(c, "templates") + os.sep))
        sink.gap(os.path.join(c, "Chart.yaml"), "helm",
                 f"Helm chart ({n} template file(s)) is not rendered here; scan the output of "
                 f"'helm template' (pre-rendered manifests are evaluated as Kubernetes)")
    for k in kustomize_dirs:
        sink.gap(k, "kustomize", "Kustomize overlay is not built here; scan the output of "
                 "'kustomize build' (its plain base manifests are evaluated on their own)")

    for d in sorted(tf_dirs):
        _terraform(d, sorted(tf_dirs[d]), sink, report, skip,
                   (cnapp_iac_azure, cnapp_iac_gcp, cnapp_iac_k8s))
    if manifests:
        _guarded(sink, manifests[0][0], KUBERNETES, cnapp_iac_k8s.evaluate_manifests,
                 manifests, sink)

    if root:
        report.results = [IacResult(r.status, r.check_id, r.fmt, _rel(r.file, root), r.line,
                                    r.resource, r.message) for r in report.results]
        report.gaps = [Gap(_rel(g.file, root), g.fmt, g.reason) for g in report.gaps]
        report.evaluated = {_rel(k, root): v for k, v in report.evaluated.items()}
    report.results.sort(key=lambda r: (r.file, r.line, r.check_id, r.resource, r.status))
    report.gaps.sort(key=lambda g: (g.file, g.fmt))
    return report


def _kustomizations(paths: Sequence[str], sink: Sink):
    """The kustomization files, and the patch files they name: a patch is a fragment of
    a manifest, and judging it as a whole one would invent findings."""
    dirs, patches = [], set()
    for p in paths:
        if os.path.basename(p).lower() not in _KUSTOMIZATION:
            continue
        dirs.append(p)
        yaml = _yaml()
        if yaml is None:
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                doc = yaml.safe_load(fh) or {}
        except Exception:                               # noqa: BLE001
            continue
        if not isinstance(doc, Mapping):
            continue
        names = list(doc.get("patchesStrategicMerge") or [])
        for key in ("patches", "patchesJson6902"):
            names += [x.get("path") for x in doc.get(key) or [] if isinstance(x, Mapping)]
        for n in names:
            if isinstance(n, str) and n and "\n" not in n:
                patches.add(os.path.normpath(os.path.join(os.path.dirname(p), n)))
    return sorted(dirs), patches


def _structured(p: str, sink: Sink, manifests: list, azure_mod) -> None:
    """A YAML or JSON file that is not CloudFormation: an ARM template, Kubernetes
    manifests, an Ansible playbook, a template left unrendered, or none of these."""
    low = p.lower()
    try:
        big = os.path.getsize(p) > MAX_BYTES
    except OSError:
        big = False
    if big:
        # Too large to read whole. A data file of that size is not IaC and is skipped;
        # one that announces itself as a template or manifest is a gap.
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                head = fh.read(20000)
        except OSError:
            return
        if _ARM_SCHEMA.search(head) or _K8S_TEXT.search(head):
            sink.gap(p, ARM if _ARM_SCHEMA.search(head) else KUBERNETES,
                     f"larger than {MAX_BYTES} bytes; not read")
        return
    text = _read(p, sink, "yaml")
    if text is None:
        return
    if low.endswith(".json"):
        try:
            doc = json.loads(text)
        except ValueError as e:
            if _ARM_SCHEMA.search(text[:4000]):
                sink.gap(p, ARM, f"ARM template is not valid JSON: {e}")
            elif _K8S_TEXT.search(text[:20000]):
                sink.gap(p, KUBERNETES, f"manifest is not valid JSON: {e}")
            return
        if isinstance(doc, Mapping) and _ARM_SCHEMA.search(str(doc.get("$schema") or "")):
            sink.report.evaluated[p] = ARM
            _guarded(sink, p, ARM, azure_mod.evaluate_arm, p, text, doc, sink)
            return
        if isinstance(doc, Mapping) and _ARM_PARAMS.search(str(doc.get("$schema") or "")):
            return
        docs = [(doc, 1)]
    else:
        if _yaml() is None:
            if _K8S_TEXT.search(text[:20000]):
                sink.gap(p, KUBERNETES, "PyYAML is not installed, so YAML manifests are "
                         "not read")
            return
        if len(_YAML_ALIAS.findall(text)) > MAX_YAML_ALIASES:
            # A document built from many aliases can expand without bound when it is
            # walked (the "billion laughs" shape). Manifests barely use aliases; a file
            # that leans on them this hard is not judged, and says so.
            if _K8S_TEXT.search(text[:20000]):
                sink.gap(p, KUBERNETES, f"more than {MAX_YAML_ALIASES} YAML aliases; not "
                         f"expanded")
            return
        try:
            docs = load_yaml_docs(text)
        except (ValueError, RuntimeError) as e:
            if _GO_TEMPLATE.search(text) and _K8S_TEXT.search(text[:20000]):
                sink.gap(p, "helm", "unrendered template ({{ }}) outside a chart; scan the "
                         "rendered output")
            elif _K8S_TEXT.search(text[:20000]):
                sink.gap(p, KUBERNETES, f"manifest is not valid YAML: {e}")
            return
    found = []
    for doc, line in docs:
        if _is_playbook(doc):
            sink.gap(p, "ansible", "Ansible playbook: no native checks evaluate it")
            return
        if isinstance(doc, Mapping) and doc.get("kind") == "List" and \
                isinstance(doc.get("items"), list):
            found += [(item, line) for item in doc["items"] if _is_k8s(item)]
        elif _is_k8s(doc):
            found.append((doc, line))
    if not found:
        return
    if any(_has_template(d) for d, _ in found):
        sink.gap(p, "helm", "unrendered template ({{ }}) in a manifest; scan the rendered "
                 "output")
        return
    sink.report.evaluated[p] = KUBERNETES
    manifests += [(p, d, line) for d, line in found]


def _siblings(directory: str, files: Sequence[str], skip=frozenset()) -> List[str]:
    """The directory's other ``.tf`` files. Terraform reads a module as the whole directory,
    so a file scanned on its own (the IDE scans one file) still needs its siblings to see a
    separate ``azurerm_storage_account_network_rules`` or a ``locals`` block."""
    try:
        names = sorted(os.listdir(directory or "."))
    except OSError:
        return []
    have = {os.path.normpath(f) for f in files} | set(skip)
    return [p for p in (os.path.join(directory, n) for n in names if n.endswith(".tf"))
            if os.path.normpath(p) not in have and os.path.isfile(p)]


def _terraform(directory: str, files: Sequence[str], sink: Sink, report: IacReport, skip,
               modules) -> None:
    blocks_: List[TfBlock] = []
    for f in files:
        text = _read(f, sink, TERRAFORM)
        if text is None:
            continue
        try:
            blocks_ += parse_tf(text, f)
        except HclError as e:
            sink.gap(f, TERRAFORM, f"HCL could not be parsed: {e}")
            continue
        report.evaluated[f] = TERRAFORM
    context: List[str] = []
    for f in _siblings(directory, files, skip):
        # context only: these blocks inform links and locals; nothing is reported on them
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                blocks_ += parse_tf(fh.read(), f)
            context.append(os.path.normpath(f))
        except (OSError, HclError) as e:
            for g in files:
                sink.gap(g, TERRAFORM, f"its module's file {os.path.basename(f)} could not be "
                         f"read ({e}), so a setting made there cannot be seen")
    module = TfModule(directory, blocks_)
    target = sink
    if context:
        target = _Filtered(sink, set(context))
    for mod in modules:
        _guarded(target, files[0] if files else directory, TERRAFORM, mod.evaluate_terraform,
                 module, target)
    for b in module.blocks:
        if b.kind == "module":
            src = b.body.get("source")
            if isinstance(src, str) and not isinstance(src, Unresolved) and \
                    not src.startswith(("./", "../")):
                target.note(b.file, f"{b.file}:{b.line}: module {'.'.join(b.labels)} comes "
                                    f"from {src}, which is not fetched (zero egress)")


def checks_for(fmt: Optional[str] = None) -> List[IacCheck]:
    """Every declared check, or one format's, in id order (importing the format modules
    so the registry is complete)."""
    from engine import cnapp_iac_azure, cnapp_iac_docker, cnapp_iac_gcp, cnapp_iac_k8s  # noqa: F401
    out = [c for c in CHECKS.values() if fmt is None or c.fmt == fmt]
    return sorted(out, key=lambda c: (c.fmt, c.id))
