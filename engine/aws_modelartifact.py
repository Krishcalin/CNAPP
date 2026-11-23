#!/usr/bin/env python3
"""aws_modelartifact.py — Phase 4 · slice 4.6: the model artifact as executable code.

A serialized model is not data. Python's pickle format encodes *instructions*, and
``REDUCE`` calls whatever callable the stream names — so loading a model artifact runs
code with the credentials of whatever loaded it. A SageMaker endpoint that pulls a
poisoned ``.pt`` from S3 executes attacker code holding the execution role. That is not a
theoretical class; it is the ordinary consequence of the format.

TWO HALVES, AND THEY ANSWER DIFFERENT QUESTIONS
------------------------------------------------
**Could the artifact be replaced?** — configuration, in-charter, and the higher-leverage
half. ``ModelDataUrl`` and ``ModelDataSource.S3Uri`` say where a container loads from. If
that bucket is writable by an external principal, whoever writes it gets code execution on
the next deploy without touching anything else. This is exactly `TFLOW-01`'s reasoning —
whoever can write the corpus writes what the model says — applied one layer down, to what
the model *is*.

And ``S3ModelDataSource`` carries an **``ETag``**. Without one the reference is *mutable*:
what runs is whatever sits at that URI at load time, and nothing in the account records
that it changed. That is the rug-pull shape from slice `3.3`, applied to artifacts.

**Is the artifact malicious?** — the data plane, opt-in, and a genuine charter crossing:
it needs ``s3:GetObject``, the action class FLOW-00 documents as deliberately excluded.
It ships in the FLOW-00 shape or not at all (decision D10).

THE SCAN NEVER EXECUTES ANYTHING
---------------------------------
The bytes MART-04 reads (the same bounded, ranged ``s3:GetObject`` as before, under the
same opt-in policy) go to ``cnapp_modelscan``, the stdlib-only static reader P5.3 added:
pickle, PyTorch (zip, legacy, tar), joblib, Keras, TensorFlow SavedModel, ONNX,
safetensors, GGUF, NumPy object arrays, and the zip / gzip / tar a SageMaker
``model.tar.gz`` wraps them in. Its pickle reader is its own bounded opcode interpreter,
checked opcode for opcode against ``pickletools.genops``; nothing anywhere calls
``pickle.load``, and a test asserts it never appears in executable code here or there — a
scanner that unpickled an artifact to check whether unpickling it is safe would be the
whole vulnerability, wearing a security label.

Pure functions over bytes and dicts. No boto3, no network, no I/O.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from engine import cnapp_modelscan as _ms

__all__ = [
    "DANGEROUS_OPCODES", "DANGEROUS_GLOBALS", "SAFE_FORMATS", "PICKLE_SUFFIXES",
    "MAX_SCAN_BYTES", "artifact_sources", "artifact_format", "scan_opcodes",
    "scan_artifact", "object_total_size", "verdict_for", "describe_findings",
    "describe_source", "CONTENTS_NOT_READ",
]

#: Opcodes that can invoke a callable. GLOBAL/STACK_GLOBAL resolve a module attribute;
#: REDUCE/INST/OBJ/NEWOBJ call it. A pickle containing none of these cannot execute.
DANGEROUS_OPCODES: Tuple[str, ...] = (
    "GLOBAL", "STACK_GLOBAL", "REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD",
)

#: module -> names whose appearance in a pickle is not explainable as model data. Read off
#: what pickle ACTUALLY emits, not from memory: ``open`` pickles as **_io.open**, and
#: ``os.system`` as **posix**.system on Linux and **nt**.system on Windows — both listed,
#: because the platform that matters is the artifact's, not the scanner's. The table now
#: lives in ``cnapp_modelscan`` beside the whole-module and traversal rules that extend it.
DANGEROUS_GLOBALS: Dict[str, Tuple[str, ...]] = _ms.DANGEROUS_GLOBALS

#: Formats that cannot execute on load. Detecting one is a PASS worth reporting: it is
#: the remediation for everything else in this module.
SAFE_FORMATS: Tuple[str, ...] = ("safetensors", "onnx")

#: Suffixes whose contents are pickle or contain one.
PICKLE_SUFFIXES: Tuple[str, ...] = (
    ".pkl", ".pickle", ".pt", ".pth", ".bin", ".joblib", ".ckpt", ".model",
)

#: How much of an artifact to read. Headers and opcode streams sit at the start of every
#: format scanned, and a bounded read is what keeps an opt-in data crossing from becoming
#: an unbounded egress bill. Anything the read did not reach is reported as not examined,
#: never as clean.
MAX_SCAN_BYTES = 8 * 1024 * 1024

CONTENTS_NOT_READ = (
    "MonitorCloud reads the artifact's OPCODE STREAM and never unpickles it: what the model "
    "weights contain is not a question this scan asks"
)

#: What each sniffed kind says about execution, for ``artifact_format``.
_KIND = {
    "zip": ("zip", True, "a ZIP container — PyTorch .pt archives hold a pickle inside"),
    "pickle": ("pickle", True, "a raw pickle stream"),
    "safetensors": ("safetensors", False,
                    "a safetensors header — a format that cannot execute on load"),
    "gguf": ("gguf", False, "a GGUF file — weights plus a chat template"),
    "onnx": ("onnx", False, "an ONNX model"),
    "npy": ("npy", None, "a NumPy array — executable only when it holds objects"),
    "hdf5": ("hdf5", True, "an HDF5 file — a legacy Keras model can carry Lambda bytecode"),
    "gzip": ("gzip", None, "a gzip stream — SageMaker model.tar.gz archives"),
}


def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


def artifact_sources(container: Optional[dict]) -> List[dict]:
    """Every S3 location one container loads a model from.

    Three places, and missing any of them means missing an artifact that executes:
    the legacy ``ModelDataUrl``, the modern ``ModelDataSource.S3DataSource``, and
    ``AdditionalModelDataSources`` — extra channels that load alongside the primary and
    are just as executable."""
    c = _d(container)
    out: List[dict] = []
    url = c.get("ModelDataUrl")
    if isinstance(url, str) and url:
        out.append({"uri": url, "channel": "ModelDataUrl", "etag": "",
                    "pinned": False, "compression": ""})
    s3 = _d(_d(c.get("ModelDataSource")).get("S3DataSource"))
    if s3.get("S3Uri"):
        out.append({"uri": s3["S3Uri"], "channel": "ModelDataSource",
                    "etag": s3.get("ETag") or "",
                    "pinned": bool(s3.get("ETag")),
                    "compression": s3.get("CompressionType") or ""})
    for extra in (c.get("AdditionalModelDataSources") or []):
        if not isinstance(extra, dict):
            continue
        e3 = _d(extra.get("S3DataSource"))
        if e3.get("S3Uri"):
            out.append({"uri": e3["S3Uri"],
                        "channel": extra.get("ChannelName") or "additional",
                        "etag": e3.get("ETag") or "",
                        "pinned": bool(e3.get("ETag")),
                        "compression": e3.get("CompressionType") or ""})
    return out


def artifact_format(uri: Optional[str], head: Optional[bytes] = None) -> dict:
    """What kind of artifact this is, from its name and its first bytes.

    The bytes win where they disagree with the suffix: a ``.bin`` holding a safetensors
    header is safe, and a ``.safetensors`` holding a pickle is not. Trusting the name
    over the content is how a scanner is talked out of a finding."""
    name = (uri or "").lower()
    fmt, executes, why = "unknown", None, ""
    if isinstance(head, (bytes, bytearray)) and head:
        kind = _ms.sniff(bytes(head[:4096]), "", None)
        if kind in _KIND:
            fmt, executes, why = _KIND[kind]
    if fmt == "unknown":
        if ".safetensors" in name:
            fmt, executes, why = "safetensors", False, "named as safetensors"
        elif ".onnx" in name:
            fmt, executes, why = "onnx", False, "named as ONNX"
        elif any(name.endswith(s) for s in PICKLE_SUFFIXES):
            fmt, executes, why = "pickle-suffixed", True, "a pickle-bearing suffix"
    return {"format": fmt, "executes": executes, "why": why,
            "safe_format": fmt in SAFE_FORMATS}


def scan_artifact(data: Optional[bytes], uri: str = "",
                  total_size: Optional[int] = None) -> dict:
    """Static scan of an artifact's leading bytes, in whatever format they hold. NEVER
    loads it. ``total_size`` is the object's real size when known (the read may be a
    prefix of it), ``cnapp_modelscan.UNKNOWN_SIZE`` when not, None when ``data`` is all
    of it. Returns ``cnapp_modelscan.FileScan.summary()``: a verdict, ``complete`` and the
    gaps that make it incomplete, and each finding with its rule and evidence."""
    name = (uri or "").rsplit("/", 1)[-1]
    if not isinstance(data, (bytes, bytearray)) or not data:
        return {"name": name, "format": "unknown", "verdict": "UNKNOWN", "complete": False,
                "parsed": False, "issues": [], "issues_total": 0, "gaps": ["no data"],
                "notes": [], "globals": [], "opcodes": [], "executable": False,
                "pickles": 0}
    return _ms.scan_bytes(bytes(data), name=name, total_size=total_size).summary()


_CONTENT_RANGE = re.compile(r"/\s*(\d+)\s*$")


def object_total_size(response: Optional[dict], read: int) -> int:
    """The object's real size from a ranged GetObject: ``ContentRange``'s total when
    given, the read itself when it came back shorter than the range asked for, and
    ``UNKNOWN_SIZE`` otherwise — never a guess that turns a prefix into a whole file."""
    cr = str(_d(response).get("ContentRange") or "")
    m = _CONTENT_RANGE.search(cr)
    if m:
        return max(int(m.group(1)), read)
    if read < MAX_SCAN_BYTES:
        return read
    return _ms.UNKNOWN_SIZE


def scan_opcodes(data: Optional[bytes]) -> dict:
    """The pickle view of :func:`scan_artifact`, in this module's original shape. NEVER
    unpickles. A stream that fails to parse is ``parsed=False``: a scanner that treated
    an unparseable artifact as clean would be defeated by appending one junk byte."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        return {"parsed": False, "reason": "no data", "opcodes": [], "globals": [],
                "dangerous_globals": [], "executable": False, "truncated": False}
    raw = bytes(data)
    s = _ms.scan_bytes(raw, name="").summary()
    dangerous = sorted({i["evidence"] for i in s["issues"] if i["rule"] == "OW-MDL-01"})
    parsed = s["pickles"] > 0
    reason = "" if parsed else ("; ".join(s["gaps"]) or "no pickle stream found")
    return {
        "parsed": parsed, "reason": reason,
        "opcodes": s["opcodes"], "globals": s["globals"],
        "dangerous_globals": dangerous,
        "executable": bool(set(s["opcodes"]) & set(DANGEROUS_OPCODES)),
        "truncated": len(raw) >= MAX_SCAN_BYTES,
    }


def verdict_for(scan: Optional[dict]) -> str:
    """MALICIOUS / SUSPICIOUS / EXECUTABLE / INERT / UNKNOWN.

    ``EXECUTABLE`` is deliberately not ``MALICIOUS``: almost every real PyTorch model
    contains ``REDUCE``, because that is how the format rebuilds a tensor. Reporting
    every model as malicious is how a scanner gets switched off. Only a construct with no
    explainable reason to be in a serialized model earns the stronger word; a reference
    the scanner cannot establish as safe is SUSPICIOUS, never clean."""
    s = _d(scan)
    if s.get("verdict"):
        return s["verdict"]
    if s.get("dangerous_globals"):
        return "MALICIOUS"                # a callable resolved before any parse failure ran
    if not s.get("parsed"):
        return "UNKNOWN"
    return "EXECUTABLE" if s.get("executable") else "INERT"


def describe_findings(scan: Optional[dict], limit: int = 5) -> str:
    """A scan's findings as one line, worst first, the count stated when it is cut."""
    issues = [i for i in (_d(scan).get("issues") or []) if isinstance(i, dict)]
    worst = sorted(issues, key=lambda i: -_ms._SEV_RANK.get(i.get("severity", ""), 0))
    shown = "; ".join(f"{i.get('rule')} {i.get('message')}" for i in worst[:limit])
    total = max(int(_d(scan).get("issues_total") or 0), len(issues))
    return shown + (f"; and {total - limit} more" if total > limit else "")


def describe_source(source: Optional[dict], write_scope: str = "") -> str:
    """One line: where the artifact comes from and what that permits."""
    s = _d(source)
    uri = s.get("uri") or "an S3 location"
    bits = []
    if write_scope:
        bits.append(f"its bucket is writable by a {write_scope.replace('_', ' ')} "
                    f"principal, so whoever writes it executes code on the next deploy")
    if not s.get("pinned"):
        bits.append("the reference carries no ETag, so what loads is whatever sits at "
                    "that URI at deploy time")
    if not bits:
        return ""
    return f"Model artifact {uri} ({s.get('channel')}): " + "; and ".join(bits)
