#!/usr/bin/env python3
"""cnapp_modelscan.py — static scanning of model files (AccuKnox parity P5.3).

A serialized model is a program for most of the formats people ship. Pickle (and so
PyTorch, joblib and scikit-learn) encodes instructions that call whatever the stream
names; a Keras archive can carry Python bytecode in a Lambda layer; a TensorFlow graph
can read and write files when it runs; an ONNX file can point its tensors at any path
on the loading host; a GGUF file carries a Jinja template that some loaders render with
full Python access. This module reads each of those formats as DATA and says what it
would do, without doing it.

WHAT IT NEVER DOES
------------------
It never unpickles, imports, executes, evaluates or loads a model framework. There is no
``pickle.load``, no ``marshal``, no ``eval``, no ``importlib`` in executable code here,
and ``tests/test_modelscan.py`` asserts so structurally. The pickle reader is its own
bounded opcode interpreter that models only the stack, the memo and the names a stream
resolves: it is checked opcode-for-opcode against ``pickletools.genops`` (which also
never executes) and against CPython's own opcode table.

FORMATS (what is detected, what is a stated gap)
------------------------------------------------
pickle / joblib (``.pkl .pickle .joblib .dill``, any protocol 0-5)
    every GLOBAL, STACK_GLOBAL, INST and EXT, with STACK_GLOBAL operands resolved through
    the modelled stack and memo (MEMOIZE / PUT / GET), so a name built from memoized or
    decoy strings is resolved the way CPython resolves it. Dotted names (protocol 4
    attribute traversal) are judged component by component. A dangerous callable is
    OW-MDL-01; a callable whose name is computed at load time, or an extension-registry
    reference, is OW-MDL-02; a global outside the known-safe reconstructors is OW-MDL-03
    (a WARN, never clean). Successive pickles in one stream are all read (the torch legacy
    format holds five). Byte strings that are themselves pickles are scanned (nested).
    GAP: joblib writes array bytes INSIDE the pickle stream, so opcodes after the first
    array are not followed.
PyTorch (``.pt .pth .bin .ckpt``)
    the zip form (every ``*.pkl`` member, including duplicates and ``constants.pkl``), the
    legacy raw form (all five pickles; the tail is tensor storage) and the legacy tar form.
    GAP: TorchScript ``code/`` members are not analysed.
Keras (``.keras``, Keras 2 SavedModel ``keras_metadata.pb``)
    ``config.json`` walked for Lambda layers carrying bytecode (Keras 3 ``__lambda__`` and
    Keras 2 ``function_type: lambda``: OW-MDL-04), ``module`` references outside Keras's own
    packages (OW-MDL-05) and dangerous ones or known Keras gadgets such as ``get_file`` and
    file-touching ``TFOpLambda`` functions (OW-MDL-06).
    GAP: legacy HDF5 (``.h5``) is NOT parsed — the standard library has no HDF5 reader and
    one written here would not be honest in this slice. The model config is searched for
    as text, so a Lambda found that way is real, but every ``.h5`` is reported NOT
    EVALUATED: the absence of a finding is not established.
TensorFlow SavedModel (``saved_model.pb``) and frozen graphs (``*.pb``)
    every NodeDef in the graph and in every library function, plus the stripped op list:
    Python hooks (PyFunc family, OW-MDL-08) and ops that read or write files or reach the
    network (OW-MDL-07). Checkpoint ops (SaveV2, RestoreV2, MergeV2Checkpoints) are how
    every SavedModel restores its own variables and are not flagged.
    GAP: text-format ``.pbtxt`` is not parsed.
ONNX (``.onnx``)
    external-data ``location`` escaping the model directory (OW-MDL-09), operator domains
    outside ``ai.onnx*`` and the ONNX Runtime built-ins that are not model-local functions
    (OW-MDL-10), negative or absurd tensor shapes (OW-MDL-11). Subgraphs (If/Loop/Scan),
    functions and training graphs are walked.
safetensors (header only)
    the 8-byte length against the file size and the reference loader's 100 MB ceiling,
    UTF-8 + JSON + duplicate keys, dtype x shape against the offsets, overlap, holes and
    unindexed trailing bytes (OW-MDL-12). ``__metadata__`` is untrusted text: checked for
    shape, never interpreted, never echoed.
GGUF (v2 and v3, either byte order)
    every count and length against the bytes that remain (the shape of the published
    loader heap-overflow CVEs), ``n_dims``, type ids, alignment and offsets (OW-MDL-14);
    absurd tensor shapes (OW-MDL-11); ``tokenizer.chat_template*`` for server-side template
    injection constructs (OW-MDL-13, the CVE-2024-34359 shape). The template check is a
    pattern match: a construct it does not know is not found.
    GAP: GGUF v1 (loaders no longer accept it) is not parsed.
NumPy (``.npy``, ``.npz``)
    object arrays carry a pickle after the header; it is scanned like any other.
Archives
    zip (central directory read through ``zipfile`` after a bounded EOCD pre-check; a
    ranged prefix is walked by local headers), gzip (bounded streaming inflate) and tar
    (an own 512-byte header walker, never ``tarfile``): members are dispatched by name and
    content. Paths that escape the extraction directory are OW-MDL-15; a member whose
    compression ratio passes the bound is OW-MDL-16 and is not inflated.

BOUNDS (``Limits``)
-------------------
Bytes read per file, header size, longest decoded string, structural entries walked,
archive members, bytes of one member, total inflated bytes, compression ratio, nesting
depth, pickle opcodes, and pickle stack + memo entries. No reader allocates by a length
the file declares: every declared length is checked against the bytes that exist before
anything is read, and payloads (tensors, raw_data, storage) are skipped by offset rather
than read. Hitting a bound is a stated gap (``complete=False``), never a clean result.

Standalone on purpose, like the pipeline auditor: stdlib only and no ``engine.`` import,
so the overwatch-scan image runs this one file by path (the ``model-scan`` engine), and
``aws_modelartifact`` imports it for MART-04 (decision D10).

CLI::

    python3 cnapp_modelscan.py PATH [--sarif FILE] [--json FILE] [--fail-on SEV]

Exit codes: 0 nothing at or above ``--fail-on`` and every file fully evaluated; 1 a
finding at or above it; 2 something was not evaluated (D5: incomplete is never a pass).
"""
from __future__ import annotations

import _compat_pickle
import argparse
import bz2
import codecs
import hashlib
import io
import json
import lzma
import os
import re
import stat
import struct
import sys
import warnings
import zipfile
import zlib
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Sequence, Set, Tuple

TOOL_NAME = "overwatch-modelscan"
TOOL_VERSION = "1.0.0"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_SEV_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
_SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0"}

KiB, MiB, GiB = 1 << 10, 1 << 20, 1 << 30
#: ``total_size`` value meaning "these bytes are a prefix of an artifact of unknown length".
UNKNOWN_SIZE = -1
#: More elements than any real tensor holds (a 256k x 16k embedding is ~2**32).
ABSURD_ELEMENTS = 1 << 40


# ═══════════════════════════════════════════════════════════════════════════════
#  Rules
# ═══════════════════════════════════════════════════════════════════════════════
RULES: Dict[str, dict] = {
    "OW-MDL-01": dict(
        severity="CRITICAL", cwe="CWE-502",
        name="Pickle stream calls a dangerous function",
        help="The stream resolves a callable that spawns processes, opens files or sockets, "
             "evaluates code or loads another pickle. GLOBAL/STACK_GLOBAL resolve it and "
             "REDUCE/INST/OBJ/NEWOBJ call it, so loading the file (torch.load, joblib.load, "
             "pickle.load) runs it with the loader's credentials. No serializer emits these "
             "for model data.",
        fix="Do not load it, including to investigate. Rebuild the model from a trusted "
            "source and publish it as safetensors."),
    "OW-MDL-02": dict(
        severity="HIGH", cwe="CWE-502",
        name="Pickle resolves a callable whose name is decided at load time",
        help="STACK_GLOBAL took operands that are not constant strings (built by an earlier "
             "call, or longer than any real name), or an EXT opcode names a callable through "
             "the loader's copyreg extension registry. Either way the callable cannot be "
             "established from the file, which is exactly why a payload would be built so.",
        fix="Treat as hostile. Rebuild the model from a trusted source as safetensors."),
    "OW-MDL-03": dict(
        severity="MEDIUM", cwe="CWE-502",
        name="Pickle references a global outside the known-safe reconstructors",
        help="Loading imports the named module and calls into it. It is not a callable this "
             "scanner knows to be dangerous, and it is not one of the reconstructors a model "
             "needs (torch, numpy and collections rebuilders), so the file is NOT "
             "established safe. Whole-model pickles of custom classes land here.",
        fix="Confirm the module is code you trust and intend to import, or save only the "
            "state dict (or safetensors) so loading needs no custom code."),
    "OW-MDL-04": dict(
        severity="HIGH", cwe="CWE-94",
        name="Keras Lambda layer carries serialized Python bytecode",
        help="A Lambda layer serialized from a lambda stores marshalled bytecode in the "
             "config. Keras 2 runs it on load; Keras 3 refuses it unless safe_mode is off "
             "(enable_unsafe_deserialization, or safe_mode=False).",
        fix="Replace the Lambda with a registered custom layer whose code ships separately "
            "and is reviewed, or rebuild the model without it."),
    "OW-MDL-05": dict(
        severity="MEDIUM", cwe="CWE-829",
        name="Keras config references code outside Keras",
        help="A 'module' reference outside keras, keras_hub, keras_cv, keras_nlp and tf_keras "
             "means loading needs that code: older Keras imports the module named in the "
             "file (CVE-2025-1550), newer Keras needs it registered.",
        fix="Confirm the module is code you trust, or rebuild with built-in layers."),
    "OW-MDL-06": dict(
        severity="HIGH", cwe="CWE-94",
        name="Keras config calls a dangerous function",
        help="The config names a module or function that executes code, touches the "
             "filesystem or fetches over the network when the model is deserialized "
             "(builtins, os, subprocess; keras.utils.get_file; a TFOpLambda wrapping "
             "tf.io.write_file, read_file, gfile or py_function).",
        fix="Do not load it. Rebuild the model from a trusted source."),
    "OW-MDL-07": dict(
        severity="HIGH", cwe="CWE-73",
        name="TensorFlow graph reads or writes files, or reaches the network",
        help="The graph contains ops such as ReadFile, WriteFile, MatchingFiles, file "
             "readers, dataset readers and writers, PrintV2 to a file, debug dumpers or RPC. "
             "Run in a serving signature, they read host files into the model's output or "
             "write attacker-chosen paths, with the server's privileges.",
        fix="Strip the op from the serving graph, or reject the model if its source is not "
            "trusted."),
    "OW-MDL-08": dict(
        severity="MEDIUM", cwe="CWE-94",
        name="TensorFlow graph contains a Python callback op",
        help="PyFunc, PyFuncStateless and EagerPyFunc call a Python function registered in "
             "the serving process. The function itself is not in the file, but the op is a "
             "hook into host Python that no exported inference graph needs.",
        fix="Re-export the model without tf.py_function / tf.numpy_function."),
    "OW-MDL-09": dict(
        severity="HIGH", cwe="CWE-22",
        name="ONNX external data points outside the model directory",
        help="A tensor's external_data 'location' is absolute, climbs with '..', or names a "
             "URI. ONNX resolves it relative to the model directory, so a crafted model "
             "reads any file the loader can read into a tensor (and back out through the "
             "model's outputs).",
        fix="Reject the model, or re-save it with onnx.save_model(..., "
            "save_as_external_data=True) so locations are relative and local."),
    "OW-MDL-10": dict(
        severity="MEDIUM", cwe="CWE-829",
        name="ONNX node uses a custom operator domain",
        help="The operator domain is not ai.onnx*, not an ONNX Runtime built-in "
             "(com.microsoft*), and not a function the model defines itself. Running it "
             "needs a native custom-op library loaded into the runtime, which is native "
             "code outside the model's own description.",
        fix="Confirm the custom-op library is one you build or trust, or re-export with "
            "standard operators."),
    "OW-MDL-11": dict(
        severity="MEDIUM", cwe="CWE-789",
        name="Tensor declares a negative or absurd shape",
        help="A declared dimension is negative, or the element count is beyond any real "
             "tensor (2**40). Loaders that allocate from declared shapes exhaust memory or "
             "overflow size arithmetic.",
        fix="Reject the file; regenerate it from the training framework."),
    "OW-MDL-12": dict(
        severity="MEDIUM", cwe="CWE-20",
        name="safetensors header is inconsistent",
        help="The header length, JSON, dtypes, shapes or offsets disagree with each other "
             "or with the file: offsets overlap, leave holes or run past the data, or bytes "
             "follow the last tensor. The reference loader rejects such files; laxer "
             "readers alias memory, and unindexed bytes are where a second payload hides "
             "(a polyglot).",
        fix="Regenerate the file with the safetensors library and verify it loads with "
            "safetensors.safe_open."),
    "OW-MDL-13": dict(
        severity="HIGH", cwe="CWE-1336",
        name="GGUF chat template contains code-execution constructs",
        help="tokenizer.chat_template is a Jinja template. Loaders that render it outside a "
             "sandbox (llama-cpp-python before 0.2.72, CVE-2024-34359) give it Python's "
             "object model: __class__/__subclasses__/__globals__ chains, the attr filter or "
             "escaped underscores reach os.popen. No chat template needs them.",
        fix="Do not serve the model with a loader that renders templates unsandboxed; "
            "replace the template with a known-good one for the model family."),
    "OW-MDL-14": dict(
        severity="HIGH", cwe="CWE-20",
        name="GGUF header carries values the format does not allow",
        help="A count or length points beyond the file, n_dims exceeds 4, a type id or "
             "alignment is out of range, or the version is unknown. Malformed counts and "
             "lengths are how the published GGUF loader heap-overflow CVEs were triggered.",
        fix="Reject the file and obtain the model from its original publisher."),
    "OW-MDL-15": dict(
        severity="MEDIUM", cwe="CWE-22",
        name="Archive member path escapes the extraction directory",
        help="A member name is absolute or climbs with '..', or a link points outside the "
             "archive. Anything that extracts the archive (SageMaker unpacks model.tar.gz "
             "into /opt/ml/model) writes outside its directory.",
        fix="Rebuild the archive with relative member paths and no links."),
    "OW-MDL-16": dict(
        severity="MEDIUM", cwe="CWE-409",
        name="Archive member is a decompression bomb",
        help="A member inflates by more than the declared ratio bound, or the archive "
             "overlaps its own entries. It was not inflated; a loader that does exhausts "
             "memory or disk.",
        fix="Reject the archive."),
    "OW-MDL-17": dict(
        severity="LOW", cwe="CWE-502",
        name="Model is in a format that can execute code on load",
        help="Nothing malicious was found, but the format itself can run code when it is "
             "loaded (pickle, PyTorch, joblib, Keras with Lambda support). That is what makes "
             "write access to the file a code-execution risk.",
        fix="Publish weights as safetensors (or ONNX / GGUF) so loading cannot execute."),
}


def severity_of(rule: str) -> str:
    return RULES.get(rule, {}).get("severity", "MEDIUM")


# ═══════════════════════════════════════════════════════════════════════════════
#  Bounds
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass(frozen=True)
class Limits:
    """Every reader's ceiling. Hitting one is a stated gap, never a clean result."""
    max_read: int = 512 * MiB          # bytes actually read from one file (skipped payload is not read)
    max_header: int = 100_000_000      # safetensors header (the reference loader's own ceiling)
    max_string: int = 1 * MiB          # longest string decoded (chat template, protocol-0 line)
    max_entries: int = 4_000_000       # structural entries walked (GGUF elements, protobuf fields)
    max_members: int = 10_000          # archive members
    max_member: int = 256 * MiB        # most of one archive member read, and the largest single read
    max_inflate: int = 1 * GiB         # total decompressed bytes per top-level file
    max_ratio: int = 200               # compression ratio past which a member is a bomb
    max_depth: int = 4                 # archive-in-archive and nested-pickle depth
    max_ops: int = 20_000_000          # pickle opcodes
    max_stack: int = 1_000_000         # pickle stack + memo entries
    max_files: int = 5000              # files one tree walk scans
    max_issues: int = 200              # findings kept per file (the total is always stated)


DEFAULT_LIMITS = Limits()


class ScanStop(Exception):
    """Why the scan of one artifact (or one member of it) stopped early."""


class Truncated(ScanStop):
    """The bytes needed lie beyond what was read (a ranged prefix)."""


class Malformed(ScanStop):
    """The data violates its own format."""


class LimitHit(ScanStop):
    """A declared bound was reached."""


class Bomb(LimitHit):
    """Decompression past the ratio bound."""


class Budget:
    """Per top-level file: bytes read, bytes inflated, entries walked, opcodes run."""
    __slots__ = ("limits", "read", "inflated", "entries", "ops")

    def __init__(self, limits: Optional[Limits] = None) -> None:
        self.limits = limits or DEFAULT_LIMITS
        self.read = self.inflated = self.entries = self.ops = 0

    def charge_read(self, n: int) -> None:
        self.read += n
        if self.read > self.limits.max_read:
            raise LimitHit(f"read budget of {self.limits.max_read} bytes reached")

    def charge_inflate(self, n: int) -> None:
        self.inflated += n
        if self.inflated > self.limits.max_inflate:
            raise LimitHit(f"inflate budget of {self.limits.max_inflate} bytes reached")

    def charge_entries(self, n: int = 1) -> None:
        self.entries += n
        if self.entries > self.limits.max_entries:
            raise LimitHit(f"budget of {self.limits.max_entries} structural entries reached")


class Blob:
    """Random access to one artifact's bytes. ``size`` is its true length when known (None
    when only a prefix of unknown length was read); ``avail`` is how many leading bytes can
    actually be read. Every read is bounded and charged; nothing is read by a length the
    data declares without that length being checked first."""
    __slots__ = ("budget", "_mv", "_fh", "_base", "avail", "size")

    def __init__(self, budget: Budget, *, mv: Optional[memoryview] = None, fh=None,
                 base: int = 0, avail: int = 0, size: Optional[int] = None) -> None:
        self.budget, self._mv, self._fh, self._base = budget, mv, fh, base
        self.avail, self.size = avail, size

    @classmethod
    def of_bytes(cls, data: bytes, budget: Budget, size: Optional[int] = None,
                 *, whole: bool = True) -> "Blob":
        mv = memoryview(data if isinstance(data, bytes) else bytes(data))
        n = len(mv)
        if size is None and whole:
            size = n
        elif size is not None and size < n:
            size = n
        return cls(budget, mv=mv, avail=n, size=size)

    @property
    def whole(self) -> bool:
        return self.size is not None and self.avail >= self.size

    @property
    def end(self) -> int:
        """Where the data ends: its true size, or (unknown) a bound no read reaches."""
        return self.size if self.size is not None else (1 << 62)

    def view(self, off: int, length: int) -> "Blob":
        """A child blob over [off, off + length) of this one."""
        if off < 0 or length < 0:
            raise Malformed("negative region")
        if self.size is not None and off + length > self.size:
            raise Malformed(f"region [{off}, {off + length}) runs past the {self.size}-byte data")
        avail = max(0, min(length, self.avail - off))
        return Blob(self.budget, mv=self._mv, fh=self._fh, base=self._base + off,
                    avail=avail, size=length)

    def read(self, off: int, n: int) -> bytes:
        if off < 0 or n < 0:
            raise Malformed("negative offset or length")
        end = min(off + n, self.avail)
        if end <= off:
            return b""
        k = end - off
        if k > self.budget.limits.max_member:
            raise LimitHit(f"a single read of {k} bytes exceeds the "
                           f"{self.budget.limits.max_member}-byte bound")
        self.budget.charge_read(k)
        if self._mv is not None:
            return self._mv[self._base + off:self._base + end].tobytes()
        self._fh.seek(self._base + off)
        return self._fh.read(k)

    def need(self, off: int, n: int) -> bytes:
        b = self.read(off, n)
        if len(b) < n:
            raise self.short(off + n)
        return b

    def short(self, end: int) -> ScanStop:
        if self.size is not None and end > self.size:
            return Malformed(f"needs byte {end} of data that is {self.size} bytes long")
        return Truncated(f"needs byte {end}; only the first {self.avail} bytes were read")

    def check_extent(self, end: int) -> None:
        if end > self.avail:
            raise self.short(end)


class _Cursor:
    """Sequential reads over a blob through a bounded buffer."""
    __slots__ = ("blob", "pos", "_buf", "_boff")
    CHUNK = 1 << 20

    def __init__(self, blob: Blob, pos: int = 0) -> None:
        self.blob, self.pos, self._buf, self._boff = blob, pos, b"", 0

    def _ensure(self, n: int) -> int:
        rel = self.pos - self._boff
        if 0 <= rel and rel + n <= len(self._buf):
            return rel
        data = self.blob.read(self.pos, max(n, self.CHUNK))
        self._buf, self._boff = data, self.pos
        if len(data) < n:
            raise self.blob.short(self.pos + n)
        return 0

    def u8(self) -> int:
        rel = self.pos - self._boff
        if 0 <= rel < len(self._buf):
            self.pos += 1
            return self._buf[rel]
        rel = self._ensure(1)
        self.pos += 1
        return self._buf[rel]

    def take(self, n: int) -> bytes:
        rel = self._ensure(n)
        self.pos += n
        return self._buf[rel:rel + n]

    def skip(self, n: int) -> None:
        end = self.pos + n
        self.blob.check_extent(end)
        self.pos = end

    def line(self, cap: int) -> bytes:
        """Up to (not including) the next newline, which must come within ``cap`` bytes."""
        rel = self.pos - self._boff
        if 0 <= rel <= len(self._buf):
            i = self._buf.find(b"\n", rel, rel + cap + 1)
            if i >= 0:
                self.pos += (i - rel) + 1
                return self._buf[rel:i]
        data = self.blob.read(self.pos, max(cap + 1, self.CHUNK))
        self._buf, self._boff = data, self.pos
        i = data.find(b"\n", 0, cap + 1)
        if i < 0:
            if len(data) > cap:
                raise LimitHit(f"a protocol-0 line longer than {cap} bytes")
            raise self.blob.short(self.pos + len(data) + 1)
        self.pos += i + 1
        return data[:i]


# ═══════════════════════════════════════════════════════════════════════════════
#  Results
# ═══════════════════════════════════════════════════════════════════════════════
def clean_text(value, cap: int = 160) -> str:
    """Attacker-supplied text made safe to put in a message or a log line: every
    non-printable character escaped (newlines, ANSI escapes, bidi overrides), and the
    length capped with the cut DECLARED, never silent."""
    s = str(value)
    out = []
    for ch in s:
        if ch.isprintable() and ch != "\\":
            out.append(ch)
        elif ch == "\\":
            out.append("\\\\")
        else:
            o = ord(ch)
            out.append(f"\\x{o:02x}" if o < 0x100 else f"\\u{o:04x}" if o < 0x10000
                       else f"\\U{o:08x}")
    t = "".join(out)
    if len(t) > cap:
        return t[:cap] + f"…(+{len(t) - cap} chars)"
    return t


@dataclass
class Issue:
    rule: str
    message: str
    member: str = ""
    evidence: str = ""

    @property
    def severity(self) -> str:
        return severity_of(self.rule)


@dataclass
class FileScan:
    """Everything known about one artifact. ``complete`` is False whenever anything was
    not evaluated; ``verdict`` never says clean about a file that is not complete."""
    name: str
    format: str = "unknown"
    executes: Optional[bool] = None       # can the FORMAT run code on load
    parsed: bool = False                  # did a reader get past the format's header
    pickles: int = 0                      # pickle streams read to their STOP
    executable: bool = False              # a construct that runs code is present
    members: int = 0
    limits: Limits = DEFAULT_LIMITS
    issues: List[Issue] = field(default_factory=list)
    issues_total: int = 0
    gaps: List[str] = field(default_factory=list)
    gaps_total: int = 0
    notes: List[str] = field(default_factory=list)
    globals: Set[str] = field(default_factory=set)
    globals_total: int = 0
    opcodes: Set[str] = field(default_factory=set)
    worst: int = 0                        # the most severe finding seen, kept or not
    bounded: bool = False                 # a pickle walk stopped at a declared bound
    _seen: Set[tuple] = field(default_factory=set, repr=False)

    def add(self, rule: str, message: str, member: str = "", evidence: str = "") -> None:
        """Record a finding. Past the per-file cap the LEAST severe kept finding gives way
        to a more severe one, and the verdict reads ``worst``, which every finding updates
        whether or not it is kept: 200 harmless-looking findings cannot push a CRITICAL
        out of the report or out of the verdict."""
        member = clean_text(member, 300)
        key = (rule, member, evidence or message)
        if key in self._seen:
            return
        if len(self._seen) < 50_000:
            self._seen.add(key)
        self.issues_total += 1
        rank = _SEV_RANK.get(severity_of(rule), 0)
        self.worst = max(self.worst, rank)
        issue = Issue(rule, message, member, evidence)
        if len(self.issues) < self.limits.max_issues:
            self.issues.append(issue)
            return
        low = min(range(len(self.issues)),
                  key=lambda k: _SEV_RANK.get(self.issues[k].severity, 0))
        if _SEV_RANK.get(self.issues[low].severity, 0) < rank:
            self.issues[low] = issue

    def note_global(self, name: str) -> None:
        self.globals_total += 1
        if len(self.globals) < 10_000:
            self.globals.add(name)

    def gap(self, member: str, why: str) -> None:
        text = clean_text(f"{member}: {why}" if member else why, 600)
        if text in self.gaps:
            return
        self.gaps_total += 1
        if len(self.gaps) < 100:
            self.gaps.append(text)

    def note(self, text: str) -> None:
        text = clean_text(text, 600)
        if text not in self.notes and len(self.notes) < 50:
            self.notes.append(text)

    @property
    def complete(self) -> bool:
        return self.gaps_total == 0

    @property
    def verdict(self) -> str:
        """MALICIOUS / SUSPICIOUS / EXECUTABLE / INERT / UNKNOWN. An incomplete INERT or
        EXECUTABLE file is reported with ``complete=False`` beside it: never clean."""
        if self.worst >= _SEV_RANK["HIGH"]:
            return "MALICIOUS"
        if self.worst == _SEV_RANK["MEDIUM"]:
            return "SUSPICIOUS"
        if not self.parsed:
            return "UNKNOWN"
        return "EXECUTABLE" if self.executable else "INERT"

    def summary(self) -> dict:
        return {
            "name": self.name, "format": self.format, "executes": self.executes,
            "verdict": self.verdict, "complete": self.complete, "parsed": self.parsed,
            "pickles": self.pickles, "executable": self.executable, "members": self.members,
            "issues": [{"rule": i.rule, "severity": i.severity, "message": i.message,
                        "member": i.member, "evidence": i.evidence} for i in self.issues],
            "issues_total": self.issues_total, "issues_truncated":
                self.issues_total > len(self.issues),
            "gaps": list(self.gaps), "gaps_total": self.gaps_total,
            "gaps_truncated": self.gaps_total > len(self.gaps),
            "notes": list(self.notes), "globals": sorted(self.globals),
            "globals_total": self.globals_total,
            "globals_truncated": self.globals_total > len(self.globals),
            "opcodes": sorted(self.opcodes),
        }


def _where(member: str, inner: str) -> str:
    return f"{member}/{inner}" if member else inner


# ═══════════════════════════════════════════════════════════════════════════════
#  Pickle: which globals are dangerous, which are known-safe
# ═══════════════════════════════════════════════════════════════════════════════
#: module -> names. Read off what pickle ACTUALLY emits (``open`` pickles as ``_io.open``,
#: ``os.system`` as ``posix.system`` / ``nt.system``), pinned by a test that pickles each
#: callable and checks this table names what CPython emits.
DANGEROUS_GLOBALS: Dict[str, Tuple[str, ...]] = {
    "_io": ("open", "open_code", "FileIO"),
    "io": ("open", "open_code", "FileIO"),
    "posix": ("system", "popen", "execv", "execve", "spawnv", "remove", "unlink"),
    "nt": ("system", "popen", "execv", "execve", "spawnv", "remove", "unlink"),
    "os": ("system", "popen", "execv", "execve", "spawnv", "remove", "rename"),
    "subprocess": ("Popen", "run", "call", "check_call", "check_output", "getoutput"),
    "builtins": ("eval", "exec", "compile", "__import__", "getattr", "setattr", "delattr",
                 "globals", "locals", "vars", "breakpoint", "input", "open", "execfile",
                 "apply", "file", "reload", "help"),
    "__builtin__": ("eval", "exec", "compile", "__import__", "getattr", "setattr", "delattr",
                    "globals", "locals", "vars", "input", "open", "execfile", "apply", "file",
                    "reload"),
    "__builtins__": ("eval", "exec", "compile", "__import__", "getattr", "setattr", "open"),
    "socket": ("socket", "create_connection"),
    "shutil": ("rmtree", "move", "copyfile"),
    "pty": ("spawn",),
    "importlib": ("import_module",),
    "webbrowser": ("open",),
    "runpy": ("_run_code", "run_path", "run_module"),
    "operator": ("attrgetter", "methodcaller"),
    "_operator": ("attrgetter", "methodcaller"),
    "types": ("CodeType", "FunctionType", "LambdaType", "MethodType", "ModuleType"),
    "codecs": ("open",),
    "gzip": ("open", "GzipFile"),
    "bz2": ("open", "BZ2File"),
    "lzma": ("open", "LZMAFile"),
    "tarfile": ("open", "TarFile"),
    "yaml": ("load", "load_all", "unsafe_load", "unsafe_load_all", "full_load",
             "full_load_all"),
    "sqlite3": ("connect",),
    "logging.config": ("dictConfig", "fileConfig", "listen", "valid_ident"),
    "uuid": ("_get_command_stdout", "_popen"),
}

#: Modules no model pickle has any business reaching, whatever the name.
DANGEROUS_MODULES = frozenset({
    "os", "posix", "nt", "subprocess", "_posixsubprocess", "socket", "_socket", "ssl",
    "pty", "runpy", "webbrowser", "ctypes", "_ctypes", "marshal", "pickle", "_pickle",
    "cPickle", "dill", "cloudpickle", "shelve", "code", "codeop", "commands",
    "multiprocessing", "sys", "pdb", "bdb", "timeit", "cProfile", "profile", "trace", "http",
    "httplib", "urllib", "urllib2", "urllib3", "requests", "aiohttp", "httpx", "ftplib",
    "smtplib", "telnetlib", "poplib", "imaplib", "nntplib", "xmlrpc", "shutil", "importlib",
    "imp", "pkgutil", "zipimport", "signal", "pydoc", "asyncio", "platform", "_thread",
    "thread", "threading", "concurrent", "ensurepip", "venv", "distutils", "setuptools",
    "site", "sysconfig", "idlelib", "lib2to3", "pip", "doctest", "unittest",
    "_osx_support", "_aix_support", "pydevd", "IPython",
})

#: Framework entry points that load ANOTHER artifact, compile code or fetch over the
#: network: a prefix match on the full dotted path.
DANGEROUS_PATHS: Tuple[str, ...] = (
    "torch.load", "torch.serialization.load", "torch.serialization._load",
    "torch.storage._load_from_bytes", "torch.hub", "torch.utils.cpp_extension",
    "torch.jit.load", "torch.jit._serialization", "torch._C._jit", "torch.package",
    "numpy.load", "numpy.lib.npyio.load", "numpy.testing._private.utils.runstring",
    "numpy.f2py", "numpy.distutils", "numpy.ctypeslib", "joblib.load",
    "joblib.numpy_pickle.load", "pandas.read_pickle", "pandas.io.pickle",
    "keras.models.load_model", "keras.saving.load_model", "keras.utils.get_file",
    "tensorflow.io.write_file", "tensorflow.io.read_file",
)

#: A component of a dotted name (protocol 4 resolves ``a.b.c`` attribute by attribute)
#: that reaches code from an otherwise innocent module.
_DANGEROUS_ATTRS = frozenset({
    "__globals__", "__builtins__", "__subclasses__", "__import__", "__getattribute__",
    "__code__", "__closure__", "__dict__", "__class__", "__mro__", "__base__", "__bases__",
    "__reduce__", "__reduce_ex__", "__loader__", "__spec__", "system", "popen", "eval",
    "exec", "execv", "execve", "spawnv", "open", "load", "loads", "write_text",
    "write_bytes", "unlink", "rmdir", "symlink_to", "hardlink_to", "chmod", "touch",
    "rename",
})

#: Reconstructors a model legitimately needs: torch's weights_only allowlist and the
#: numpy / collections / builtins it relies on. Exact full names only: an allowlisted
#: MODULE would admit ``module.os.system`` through attribute traversal.
SAFE_GLOBALS = frozenset({
    "collections.OrderedDict", "collections.defaultdict", "collections.Counter",
    "collections.deque",
    "builtins.set", "builtins.frozenset", "builtins.bytearray", "builtins.complex",
    "builtins.slice", "builtins.range", "builtins.object", "builtins.int",
    "builtins.float", "builtins.bool", "builtins.str", "builtins.bytes", "builtins.list",
    "builtins.dict", "builtins.tuple",
    "copyreg._reconstructor", "_codecs.encode",
    "datetime.datetime", "datetime.date", "datetime.time", "datetime.timedelta",
    "datetime.timezone",
    "torch._utils._rebuild_tensor", "torch._utils._rebuild_tensor_v2",
    "torch._utils._rebuild_tensor_v3", "torch._utils._rebuild_parameter",
    "torch._utils._rebuild_parameter_with_state", "torch._utils._rebuild_qtensor",
    "torch._utils._rebuild_sparse_tensor", "torch._utils._rebuild_device_tensor_from_numpy",
    "torch._utils._rebuild_meta_tensor_no_storage", "torch._utils._rebuild_wrapper_subclass",
    "torch._utils._rebuild_nested_tensor", "torch._tensor._rebuild_from_type_v2",
    "torch.nn.parameter.Parameter", "torch.Tensor", "torch.Size", "torch.device",
    "torch.serialization._get_layout", "torch.storage.UntypedStorage",
    "torch.storage.TypedStorage", "torch.strided", "torch.sparse_coo",
    "torch.contiguous_format", "torch.channels_last", "torch.preserve_format",
    "numpy.core.multiarray._reconstruct", "numpy._core.multiarray._reconstruct",
    "numpy.core.multiarray.scalar", "numpy._core.multiarray.scalar", "numpy.ndarray",
    "numpy.dtype",
    "joblib.numpy_pickle.NumpyArrayWrapper", "joblib.numpy_pickle.NDArrayWrapper",
    "joblib.numpy_pickle.ZNDArrayWrapper",
})
SAFE_GLOBALS = SAFE_GLOBALS | frozenset("torch." + d for d in (
    "float", "float16", "float32", "float64", "bfloat16", "half", "double", "int", "int8",
    "int16", "int32", "int64", "uint8", "uint16", "uint32", "uint64", "long", "short",
    "bool", "complex32", "complex64", "complex128", "cfloat", "cdouble", "chalf", "qint8",
    "quint8", "qint32", "quint4x2", "quint2x4", "float8_e4m3fn", "float8_e5m2",
    "float8_e4m3fnuz", "float8_e5m2fnuz", "float8_e8m0fnu", "float4_e2m1fn_x2", "bits8",
    "bits16"))
_SAFE_PATTERNS = (
    re.compile(r"torch\.(?:cuda\.)?[A-Za-z0-9]+Storage"),
    re.compile(r"numpy\.dtypes\.[A-Za-z0-9]+DType"),
)


def _compat(module: str, name: str) -> Tuple[str, str]:
    """What a protocol 0-2 stream resolves to: Unpickler.find_class applies
    _compat_pickle's NAME_MAPPING, else its IMPORT_MAPPING, when proto < 3."""
    if (module, name) in _compat_pickle.NAME_MAPPING:
        return _compat_pickle.NAME_MAPPING[(module, name)]
    return _compat_pickle.IMPORT_MAPPING.get(module, module), name


def _danger(module: str, name: str) -> str:
    """Why (module, name) is dangerous, or ''."""
    mparts = module.split(".")
    top = mparts[0]
    if top in DANGEROUS_MODULES or top.lstrip("_") in DANGEROUS_MODULES:
        return f"module {top}"
    nparts = name.split(".")
    if nparts[0] in DANGEROUS_GLOBALS.get(module, ()):
        return f"{module}.{nparts[0]}"
    full = f"{module}.{name}"
    for g in DANGEROUS_PATHS:
        if full == g or full.startswith(g + "."):
            return g
    for comp in mparts[1:] + nparts:
        if comp in _DANGEROUS_ATTRS or comp.lstrip("_") in DANGEROUS_MODULES:
            return f"reaches {comp} through {clean_text(full, 120)}"
    return ""


def classify_global(module: str, name: str, proto: int = 4) -> Tuple[str, str]:
    """('dangerous' | 'safe' | 'unknown', why) for a global a stream resolves.
    Danger is judged on the name as written AND as a protocol 0-2 loader maps it; safety
    only on what the loader actually resolves, and only for exact allowlisted names."""
    cands = [(module, name)]
    if proto < 3:
        mapped = _compat(module, name)
        if mapped != (module, name):
            cands.append(mapped)
    for m, n in cands:
        why = _danger(m, n)
        if why:
            return "dangerous", why
    m, n = cands[-1]
    full = f"{m}.{n}"
    if full in SAFE_GLOBALS or any(p.fullmatch(full) for p in _SAFE_PATTERNS):
        return "safe", ""
    return "unknown", "not a reconstructor a model needs"


# ═══════════════════════════════════════════════════════════════════════════════
#  Pickle: the bounded opcode interpreter (models the stack and memo; executes nothing)
# ═══════════════════════════════════════════════════════════════════════════════
#: CPython's opcode table, code -> name. Pinned against ``pickletools.opcodes``.
PICKLE_OPCODES: Dict[int, str] = {
    0x28: "MARK", 0x2e: "STOP", 0x30: "POP", 0x31: "POP_MARK", 0x32: "DUP", 0x46: "FLOAT",
    0x49: "INT", 0x4a: "BININT", 0x4b: "BININT1", 0x4c: "LONG", 0x4d: "BININT2",
    0x4e: "NONE", 0x50: "PERSID", 0x51: "BINPERSID", 0x52: "REDUCE", 0x53: "STRING",
    0x54: "BINSTRING", 0x55: "SHORT_BINSTRING", 0x56: "UNICODE", 0x58: "BINUNICODE",
    0x61: "APPEND", 0x62: "BUILD", 0x63: "GLOBAL", 0x64: "DICT", 0x7d: "EMPTY_DICT",
    0x65: "APPENDS", 0x67: "GET", 0x68: "BINGET", 0x69: "INST", 0x6a: "LONG_BINGET",
    0x6c: "LIST", 0x5d: "EMPTY_LIST", 0x6f: "OBJ", 0x70: "PUT", 0x71: "BINPUT",
    0x72: "LONG_BINPUT", 0x73: "SETITEM", 0x74: "TUPLE", 0x29: "EMPTY_TUPLE",
    0x75: "SETITEMS", 0x47: "BINFLOAT", 0x80: "PROTO", 0x81: "NEWOBJ", 0x82: "EXT1",
    0x83: "EXT2", 0x84: "EXT4", 0x85: "TUPLE1", 0x86: "TUPLE2", 0x87: "TUPLE3",
    0x88: "NEWTRUE", 0x89: "NEWFALSE", 0x8a: "LONG1", 0x8b: "LONG4", 0x42: "BINBYTES",
    0x43: "SHORT_BINBYTES", 0x8c: "SHORT_BINUNICODE", 0x8d: "BINUNICODE8",
    0x8e: "BINBYTES8", 0x8f: "EMPTY_SET", 0x90: "ADDITEMS", 0x91: "FROZENSET",
    0x92: "NEWOBJ_EX", 0x93: "STACK_GLOBAL", 0x94: "MEMOIZE", 0x95: "FRAME",
    0x96: "BYTEARRAY8", 0x97: "NEXT_BUFFER", 0x98: "READONLY_BUFFER",
}
#: Opcodes that invoke a callable. A stream with none of them runs no code.
CALL_OPCODES = frozenset({"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD"})
#: Fixed-width constants: code -> argument bytes. Each pushes one value.
_FIXED_PUSH = {0x4a: 4, 0x4b: 1, 0x4d: 2, 0x47: 8, 0x4e: 0, 0x88: 0, 0x89: 0, 0x5d: 0,
               0x29: 0, 0x7d: 0, 0x8f: 0, 0x97: 0}
#: The torch legacy (non-zip) format starts with a pickle of this number.
TORCH_LEGACY_MAGIC = 0x1950a86a20f9469cfc6c
_STR_KEEP = 64 * KiB          # longest string kept as a value (a module or name)
_RETAIN_MAX = 64 * MiB        # total string bytes kept as values per stream
_NESTED_MAX = 32              # nested pickles examined per stream


class _Opaque:
    __slots__ = ()

    def __repr__(self) -> str:
        return "<value>"


_OPAQUE = _Opaque()


class _LongStr:
    """A string too long to keep: its length, not its content."""
    __slots__ = ("length",)

    def __init__(self, length: int) -> None:
        self.length = length


_PROTO0_GLOBAL = re.compile(rb"c[A-Za-z_][\w.]{0,200}\n[A-Za-z_][\w.]{0,200}\n")


def looks_like_pickle(head: bytes) -> bool:
    """Whether bytes open the way a pickle stream opens (protocol 2+ PROTO, or a
    protocol-0 GLOBAL). Used to find pickles nested inside byte strings."""
    if len(head) >= 3 and head[0] == 0x80 and head[1] <= 5 and head[2] in PICKLE_OPCODES:
        return True
    return bool(_PROTO0_GLOBAL.match(head[:420]))


def _candidate(nested: list, entry: tuple) -> None:
    """Keep a nested-pickle candidate, up to one past the number examined: the extra one
    is what tells ``_scan_nested`` that some were not, and the list (and the escaped
    values it holds) stays bounded however many strings a stream carries."""
    if len(nested) <= _NESTED_MAX:
        nested.append(entry)


def _decode_line(raw: bytes, codec: str, what: str, at: int) -> str:
    try:
        return raw.decode(codec)
    except UnicodeDecodeError:
        raise Malformed(f"{what} at offset {at} is not {codec}") from None


def _int_line(raw: bytes, what: str, at: int) -> int:
    try:
        return int(raw)
    except ValueError:
        raise Malformed(f"{what} at offset {at} is not an integer") from None


def _run_pickle(cur: _Cursor, fs: FileScan, member: str, budget: Budget,
                nested: List[Tuple[int, int, Optional[bytes]]]) -> object:
    """Walk ONE pickle to its STOP, modelling what CPython's _pickle.c does to its stack,
    marks and memo, and recording every name it resolves. Returns the value STOP pops.
    Raises Malformed exactly where the real unpickler would refuse the stream."""
    lim = budget.limits
    stack: list = []
    meta: List[list] = []
    memo: Dict[int, object] = {}
    held = 0
    proto = 0
    retained = 0
    ops = fs.opcodes
    u8, take = cur.u8, cur.take

    def underflow(at: int) -> Malformed:
        return Malformed(f"unpickling stack underflow at offset {at}")

    def frame(at: int) -> list:
        nonlocal stack, held
        if not meta:
            raise Malformed(f"could not find MARK at offset {at}")
        items = stack
        stack = meta.pop()
        held -= len(stack)
        return items

    def note_global(module: str, name: str, how: str) -> None:
        fs.note_global(f"{module}.{name}")
        kind, why = classify_global(module, name, proto)
        ev = clean_text(f"{module}.{name}", 200)
        if kind == "dangerous":
            fs.add("OW-MDL-01", f"pickle {how} {ev} ({clean_text(why, 160)})", member, ev)
        elif kind == "unknown":
            fs.add("OW-MDL-03", f"pickle {how} {ev}, which is not a known-safe "
                                f"reconstructor", member, ev)

    def push_payload(n: int, kind: str) -> None:
        """A string/bytes payload of n bytes at the cursor."""
        nonlocal retained
        at = cur.pos
        if kind != "bytes" and n <= _STR_KEEP and retained + n <= _RETAIN_MAX:
            raw = take(n)
            retained += n
            if len(raw) >= 3 and looks_like_pickle(raw[:420]):
                _candidate(nested, (at, n, None))
            if kind == "utf8":
                try:
                    stack.append(raw.decode("utf-8", "surrogatepass"))
                except UnicodeDecodeError:
                    raise Malformed(f"string at offset {at} is not UTF-8") from None
            else:
                stack.append(raw.decode("latin-1"))
            return
        head = take(min(n, 420))
        if n >= 3 and looks_like_pickle(head):
            _candidate(nested, (at, n, None))
        cur.skip(n - len(head))
        stack.append(_OPAQUE if kind == "bytes" else _LongStr(n))

    while True:
        budget.ops += 1
        if budget.ops > lim.max_ops:
            raise LimitHit(f"pickle opcode budget of {lim.max_ops} reached")
        if not budget.ops & 0xFFF:
            if held + len(stack) + len(meta) + len(memo) > lim.max_stack:
                raise LimitHit(f"pickle stack and memo bound of {lim.max_stack} entries reached")
        at = cur.pos
        code = u8()
        name = PICKLE_OPCODES.get(code)
        if name is None:
            raise Malformed(f"invalid pickle opcode 0x{code:02x} at offset {at}")
        ops.add(name)
        if code == 0x71:                                   # BINPUT
            k = u8()
            if not stack:
                raise underflow(at)
            memo[k] = stack[-1]
        elif code == 0x68:                                 # BINGET
            k = u8()
            if k not in memo:
                raise Malformed(f"memo key {k} not found at offset {at}")
            stack.append(memo[k])
        elif code == 0x94:                                 # MEMOIZE
            if not stack:
                raise underflow(at)
            memo[len(memo)] = stack[-1]
        elif code in _FIXED_PUSH:
            n = _FIXED_PUSH[code]
            if n:
                take(n)
            stack.append(_OPAQUE)
        elif code == 0x8c:                                 # SHORT_BINUNICODE
            push_payload(u8(), "utf8")
        elif code == 0x58 or code == 0x8d:                 # BINUNICODE / BINUNICODE8
            n = struct.unpack("<I" if code == 0x58 else "<Q", take(4 if code == 0x58 else 8))[0]
            push_payload(n, "utf8")
        elif code == 0x28:                                 # MARK
            meta.append(stack)
            held += len(stack)
            stack = []
        elif code in (0x74, 0x6c, 0x91):                   # TUPLE, LIST, FROZENSET
            frame(at)
            stack.append(_OPAQUE)
        elif code == 0x85 or code == 0x86 or code == 0x87:  # TUPLE1..3
            k = code - 0x84
            if len(stack) < k:
                raise underflow(at)
            del stack[-k:]
            stack.append(_OPAQUE)
        elif code == 0x52:                                 # REDUCE
            if len(stack) < 2:
                raise underflow(at)
            del stack[-2:]
            stack.append(_OPAQUE)
            fs.executable = True
        elif code == 0x62:                                 # BUILD
            if len(stack) < 2:
                raise underflow(at)
            stack.pop()
            fs.executable = True
        elif code == 0x75:                                 # SETITEMS
            items = frame(at)
            if len(items) % 2:
                raise Malformed(f"odd number of items for SETITEMS at offset {at}")
            if not stack:
                raise underflow(at)
        elif code == 0x65 or code == 0x90:                 # APPENDS, ADDITEMS
            frame(at)
            if not stack:
                raise underflow(at)
        elif code == 0x73:                                 # SETITEM
            if len(stack) < 3:
                raise underflow(at)
            del stack[-2:]
        elif code == 0x61:                                 # APPEND
            if len(stack) < 2:
                raise underflow(at)
            stack.pop()
        elif code == 0x51:                                 # BINPERSID
            if not stack:
                raise underflow(at)
            stack[-1] = _OPAQUE
        elif code == 0x72:                                 # LONG_BINPUT
            k = struct.unpack("<I", take(4))[0]
            if not stack:
                raise underflow(at)
            memo[k] = stack[-1]
        elif code == 0x6a:                                 # LONG_BINGET
            k = struct.unpack("<I", take(4))[0]
            if k not in memo:
                raise Malformed(f"memo key {k} not found at offset {at}")
            stack.append(memo[k])
        elif code == 0x95:                                 # FRAME
            take(8)
        elif code == 0x80:                                 # PROTO
            proto = u8()
            if proto > 5:
                raise Malformed(f"unsupported pickle protocol {proto}")
        elif code == 0x93:                                 # STACK_GLOBAL
            if len(stack) < 2:
                raise underflow(at)
            nm = stack.pop()
            mod = stack.pop()
            if type(nm) is str and type(mod) is str:
                note_global(mod, nm, "resolves")
            else:
                what = ("an operand longer than any real name"
                        if isinstance(nm, _LongStr) or isinstance(mod, _LongStr)
                        else "operands that are not constant strings")
                fs.add("OW-MDL-02", f"pickle STACK_GLOBAL at offset {at} takes {what}, so the "
                                    f"callable is decided at load time", member,
                       f"STACK_GLOBAL@{at}")
            stack.append(_OPAQUE)
        elif code == 0x63:                                 # GLOBAL
            mod = _decode_line(cur.line(lim.max_string), "utf-8", "GLOBAL module", at)
            nm = _decode_line(cur.line(lim.max_string), "utf-8", "GLOBAL name", at)
            if not mod or not nm:
                raise Malformed(f"GLOBAL at offset {at} has an empty name")
            if len(mod) > _STR_KEEP or len(nm) > _STR_KEEP:
                fs.add("OW-MDL-02", f"pickle GLOBAL at offset {at} names a callable longer "
                                    f"than any real name", member, f"GLOBAL@{at}")
            else:
                note_global(mod, nm, "resolves")
            stack.append(_OPAQUE)
        elif code == 0x81:                                 # NEWOBJ
            if len(stack) < 2:
                raise underflow(at)
            del stack[-2:]
            stack.append(_OPAQUE)
            fs.executable = True
        elif code == 0x92:                                 # NEWOBJ_EX
            if len(stack) < 3:
                raise underflow(at)
            del stack[-3:]
            stack.append(_OPAQUE)
            fs.executable = True
        elif code == 0x69:                                 # INST
            if not meta:
                raise Malformed(f"could not find MARK at offset {at}")
            mod = _decode_line(cur.line(lim.max_string), "ascii", "INST module", at)
            nm = _decode_line(cur.line(lim.max_string), "ascii", "INST name", at)
            if not mod or not nm:
                raise Malformed(f"INST at offset {at} has an empty name")
            note_global(mod, nm, "instantiates")
            frame(at)
            stack.append(_OPAQUE)
            fs.executable = True
        elif code == 0x6f:                                 # OBJ
            items = frame(at)
            if not items:
                raise underflow(at)
            stack.append(_OPAQUE)
            fs.executable = True
        elif code in (0x82, 0x83, 0x84):                   # EXT1/2/4
            n = {0x82: 1, 0x83: 2, 0x84: 4}[code]
            raw = take(n)
            ext = int.from_bytes(raw, "little", signed=(n == 4))
            if ext <= 0:
                raise Malformed(f"EXT specifies code <= 0 at offset {at}")
            fs.add("OW-MDL-02", f"pickle {name} {ext} at offset {at} names a callable through "
                                f"the loader's copyreg extension registry, which the file "
                                f"does not contain", member, f"{name}:{ext}")
            stack.append(_OPAQUE)
        elif code == 0x2e:                                 # STOP
            if not stack:
                raise underflow(at)
            return stack.pop()
        elif code == 0x30:                                 # POP
            if stack:
                stack.pop()
            elif meta:
                stack = meta.pop()
                held -= len(stack)
            else:
                raise underflow(at)
        elif code == 0x31:                                 # POP_MARK
            frame(at)
        elif code == 0x32:                                 # DUP
            if not stack:
                raise underflow(at)
            stack.append(stack[-1])
        elif code == 0x64:                                 # DICT
            items = frame(at)
            if len(items) % 2:
                raise Malformed(f"odd number of items for DICT at offset {at}")
            stack.append(_OPAQUE)
        elif code == 0x8a:                                 # LONG1
            n = u8()
            raw = take(n)
            stack.append(int.from_bytes(raw, "little", signed=True) if n <= 16 else _OPAQUE)
        elif code == 0x8b:                                 # LONG4
            n = struct.unpack("<i", take(4))[0]
            if n < 0:
                raise Malformed(f"LONG pickle has negative byte count at offset {at}")
            cur.skip(n)
            stack.append(_OPAQUE)
        elif code == 0x55:                                 # SHORT_BINSTRING
            push_payload(u8(), "latin-1")
        elif code == 0x54:                                 # BINSTRING
            n = struct.unpack("<i", take(4))[0]
            if n < 0:
                raise Malformed(f"BINSTRING pickle has negative byte count at offset {at}")
            push_payload(n, "latin-1")
        elif code == 0x43:                                 # SHORT_BINBYTES
            push_payload(u8(), "bytes")
        elif code == 0x42:                                 # BINBYTES
            push_payload(struct.unpack("<I", take(4))[0], "bytes")
        elif code == 0x8e or code == 0x96:                 # BINBYTES8, BYTEARRAY8
            n = struct.unpack("<Q", take(8))[0]
            if n > sys.maxsize:
                raise Malformed(f"{name} exceeds the system's maximum size at offset {at}")
            push_payload(n, "bytes")
        elif code == 0x98:                                 # READONLY_BUFFER
            if not stack:
                raise underflow(at)
        elif code == 0x53:                                 # STRING
            raw = cur.line(lim.max_string)
            if len(raw) < 2 or raw[:1] != raw[-1:] or raw[:1] not in (b"'", b'"'):
                raise Malformed(f"the STRING opcode argument must be quoted (offset {at})")
            try:
                val = codecs.escape_decode(raw[1:-1])[0]
            except ValueError:
                raise Malformed(f"STRING at offset {at} has a bad escape") from None
            if len(val) >= 3 and looks_like_pickle(val[:420]):
                _candidate(nested, (at, len(val), val))  # an escaped value: kept in memory
            stack.append(val.decode("latin-1") if len(val) <= _STR_KEEP else _LongStr(len(val)))
        elif code == 0x56:                                 # UNICODE
            raw = cur.line(lim.max_string)
            try:
                val = raw.decode("raw_unicode_escape")
            except UnicodeDecodeError:
                raise Malformed(f"UNICODE at offset {at} does not decode") from None
            stack.append(val if len(val) <= _STR_KEEP else _LongStr(len(val)))
        elif code in (0x49, 0x4c, 0x46):                   # INT, LONG, FLOAT
            # Not validated: CPython parses these with strtol / PyOS_string_to_double and
            # accepts forms int() refuses ("0x10"). Refusing what it accepts would stop the
            # walk early; accepting what it refuses only reads further. The value is unused.
            cur.line(lim.max_string)
            stack.append(_OPAQUE)
        elif code == 0x67:                                 # GET
            k = _int_line(cur.line(lim.max_string), "GET", at)
            if k not in memo:
                raise Malformed(f"memo key {k} not found at offset {at}")
            stack.append(memo[k])
        elif code == 0x70:                                 # PUT
            k = _int_line(cur.line(lim.max_string), "PUT", at)
            if k < 0:
                raise Malformed(f"negative PUT argument at offset {at}")
            if not stack:
                raise underflow(at)
            memo[k] = stack[-1]
        elif code == 0x50:                                 # PERSID
            _decode_line(cur.line(lim.max_string), "ascii", "PERSID", at)
            stack.append(_OPAQUE)
        else:                                              # pragma: no cover - table is total
            raise Malformed(f"unhandled pickle opcode {name}")


def _scan_pickles(blob: Blob, fs: FileScan, member: str, depth: int,
                  *, probe: bool = False) -> None:
    """Every pickle in ``blob``, back to back, then any pickle nested in their strings.

    ``probe``: the file only MIGHT be a pickle (an ambiguous suffix). A stream that fails
    before its second opcode is then "not a pickle" rather than a gap."""
    budget = blob.budget
    cur = _Cursor(blob)
    nested: List[Tuple[int, int, Optional[bytes]]] = []
    count = 0
    legacy = False
    g0, i0 = fs.globals_total, fs.issues_total
    try:
        while True:
            if cur.pos >= blob.avail:
                if not blob.whole:
                    fs.gap(member, f"the stream continues past the {blob.avail} bytes read")
                break
            start = cur.pos
            try:
                val = _run_pickle(cur, fs, member, budget, nested)
            except Malformed as e:
                if count == 0:
                    # A stream that failed before naming any callable ran nothing even in
                    # CPython (code is reached only through a resolved global), so under an
                    # ambiguous suffix it is "not a pickle", not a gap.
                    if probe and fs.globals_total == g0 and fs.issues_total == i0:
                        fs.note(f"{member or fs.name}: not a pickle stream")
                        return
                    if any(g.startswith("joblib.numpy_pickle.") for g in fs.globals):
                        fs.gap(member, "joblib stores array bytes inside the pickle stream; "
                                       "opcodes after the first array were not followed")
                    else:
                        fs.gap(member, f"does not parse as a pickle stream ({e})")
                else:
                    left = (blob.size if blob.size is not None else blob.avail) - start
                    fs.gap(member, f"{left} byte(s) after pickle #{count} are not a pickle "
                                   f"stream and were not examined ({e})")
                break
            count += 1
            fs.pickles += 1
            fs.parsed = True
            fs.executes = True
            if count == 1 and val == TORCH_LEGACY_MAGIC:
                legacy = True
                fs.format = "pytorch-legacy"
            if legacy and count == 5:
                left = (blob.size if blob.size is not None else blob.avail) - cur.pos
                fs.note(f"{member or fs.name}: torch legacy format; the {left} bytes after its "
                        f"five pickles are tensor storage, which no loader reads as a pickle")
                break
    except Truncated as e:
        fs.parsed = fs.parsed or count > 0
        fs.gap(member, f"pickle stream truncated ({e})")
    except LimitHit as e:
        fs.bounded = True
        fs.gap(member, str(e))
    _scan_nested(blob, fs, member, depth, nested)


def _scan_nested(blob: Blob, fs: FileScan, member: str, depth: int,
                 nested: List[Tuple[int, int, Optional[bytes]]]) -> None:
    """Pickles hidden inside byte strings of a pickle. A nested candidate is DATA until it
    proves otherwise: its findings are real (a loader that unpickles it runs them), its
    parse failures are not gaps."""
    if not nested:
        return
    lim = blob.budget.limits
    if depth + 1 > lim.max_depth:
        fs.gap(member, f"{len(nested)} nested pickle(s) deeper than {lim.max_depth} levels "
                       f"not examined")
        return
    if len(nested) > _NESTED_MAX:
        fs.gap(member, f"nested pickle candidates beyond the first {_NESTED_MAX} not examined")
    for off, n, val in nested[:_NESTED_MAX]:
        label = (f"{member} > " if member else "") + f"nested pickle @{off}"
        sub = FileScan(name=fs.name, limits=fs.limits)
        try:
            child = blob.view(off, n) if val is None else Blob.of_bytes(val, blob.budget)
            _scan_pickles(child, sub, label, depth + 1, probe=True)
        except LimitHit:
            sub.bounded = True
        except ScanStop:
            pass
        if sub.bounded:
            # A parse failure in a candidate is not a gap (it is data until it proves
            # otherwise), but a BOUND that stopped the walk is: what lay past it in a
            # stream that had read as a pickle that far was not examined.
            fs.bounded = True
            fs.gap(label, "a scan bound was reached inside this nested pickle; the rest of "
                          "it was not examined")
        for i in sub.issues:
            fs.add(i.rule, i.message + " (in a pickle nested inside a byte string)",
                   i.member, i.evidence)
        for g in sorted(sub.globals):
            fs.note_global(g)


# ═══════════════════════════════════════════════════════════════════════════════
#  Protocol buffers: a bounded wire-format walker (no protobuf dependency)
# ═══════════════════════════════════════════════════════════════════════════════
class _PB:
    """Fields of a protobuf message, read straight off the wire format: varint (0),
    64-bit (1), length-delimited (2) and 32-bit (5). Groups (3/4) are refused. A
    length-delimited field yields its span and is skipped, never read, unless asked."""

    MAX_NEST = 64

    def __init__(self, blob: Blob) -> None:
        self.blob = blob
        self.cur = _Cursor(blob)

    def varint(self) -> int:
        r, shift = 0, 0
        u8 = self.cur.u8
        for _ in range(10):
            b = u8()
            r |= (b & 0x7f) << shift
            if not b & 0x80:
                return r
            shift += 7
        raise Malformed("protobuf varint longer than ten bytes")

    def fields(self, start: int, end: int) -> Iterator[Tuple[int, int, int, int]]:
        """(field, wire, value_or_offset, length): for wire 2, the span; else the value."""
        cur = self.cur
        cur.pos = start
        charge = self.blob.budget.charge_entries
        while cur.pos < end:
            charge()
            key = self.varint()
            f, w = key >> 3, key & 7
            if f == 0:
                raise Malformed("protobuf field number 0")
            if w == 0:
                v = self.varint()
                yield f, 0, v, 0
            elif w == 2:
                n = self.varint()
                off = cur.pos
                if off + n > end:
                    raise self.blob.short(off + n) if end >= self.blob.end else \
                        Malformed(f"protobuf field {f} runs past its message")
                yield f, 2, off, n
                cur.pos = off + n
            elif w == 1:
                v = struct.unpack("<Q", cur.take(8))[0]
                yield f, 1, v, 0
            elif w == 5:
                v = struct.unpack("<I", cur.take(4))[0]
                yield f, 5, v, 0
            else:
                raise Malformed(f"protobuf wire type {w} (field {f})")
        if cur.pos != end:
            raise Malformed("protobuf message overruns its length")

    def text(self, off: int, n: int, cap: int = 4096) -> str:
        self.cur.pos = off
        return self.cur.take(min(n, cap)).decode("utf-8", "replace")

    def raw(self, off: int, n: int) -> bytes:
        self.cur.pos = off
        return self.cur.take(n)

    def ints(self, wire: int, val: int, off: int, n: int) -> List[int]:
        """A repeated int64 field, packed (wire 2) or not (wire 0), as signed values."""
        if wire == 0:
            vals = [val]
        elif wire == 2:
            vals = []
            self.cur.pos = off
            while self.cur.pos < off + n:
                self.blob.budget.charge_entries()
                vals.append(self.varint())
        else:
            return []
        return [v - (1 << 64) if v >= (1 << 63) else v for v in vals]


def _element_count(dims: Sequence[int]) -> Tuple[int, str]:
    """(elements, problem) — the product, stopping once it is absurd."""
    total = 1
    for d in dims:
        if d < 0:
            return 0, f"negative dimension {d}"
        total *= d
        if total > ABSURD_ELEMENTS:
            return total, f"more than 2**40 elements ({clean_text(list(dims)[:8], 80)})"
    return total, ""


# ── TensorFlow (field numbers: tensorflow/core/protobuf/saved_model.proto,
#    meta_graph.proto; tensorflow/core/framework/graph.proto, node_def.proto,
#    function.proto, op_def.proto, attr_value.proto) ───────────────────────────────
#   SavedModel:     saved_model_schema_version=1, meta_graphs=2
#   MetaGraphDef:   meta_info_def=1, graph_def=2
#   MetaInfoDef:    stripped_op_list=2 (OpList: op=1; OpDef: name=1)
#   GraphDef:       node=1, library=2
#   FunctionDefLibrary: function=1;  FunctionDef: signature=1 (OpDef), node_def=3
#   NodeDef:        name=1, op=2, attr=5 (map entry: key=1, value=2; AttrValue: s=2)
TF_PYTHON_OPS = frozenset({"PyFunc", "PyFuncStateless", "EagerPyFunc"})
TF_FILE_OPS = frozenset({
    "ReadFile", "WriteFile", "MatchingFiles", "MatchingFilesDataset",
    "WholeFileReader", "WholeFileReaderV2", "TextLineReader", "TextLineReaderV2",
    "FixedLengthRecordReader", "FixedLengthRecordReaderV2", "TFRecordReader",
    "TFRecordReaderV2", "LMDBReader", "IdentityReader", "IdentityReaderV2",
    "TextLineDataset", "TFRecordDataset", "TFRecordDatasetV2", "FixedLengthRecordDataset",
    "FixedLengthRecordDatasetV2", "CSVDataset", "CSVDatasetV2", "ExperimentalCSVDataset",
    "SqlDataset", "ExperimentalSqlDataset", "LMDBDataset", "ExperimentalLMDBDataset",
    "LoadDataset", "SaveDataset", "SaveDatasetV2", "SnapshotDataset", "SnapshotDatasetV2",
    "ImmutableConst", "CreateSummaryFileWriter", "WriteSummary", "WriteScalarSummary",
    "WriteHistogramSummary", "WriteImageSummary", "WriteAudioSummary",
    "WriteRawProtoSummary", "WriteGraphSummary", "DatasetToTFRecord",
    "ExperimentalDatasetToTFRecord", "FileSystemSetConfiguration", "DebugIdentity",
    "DebugIdentityV2",
    "DebugIdentityV3", "DebugNanCount", "DebugNumericSummary", "DebugNumericSummaryV2",
})
TF_NETWORK_OPS = frozenset({
    "DataServiceDataset", "DataServiceDatasetV2", "DataServiceDatasetV3",
    "DataServiceDatasetV4", "RpcServer", "RpcClient", "RpcCall", "RpcServerStart",
    "RpcServerRegister", "RpcCheckStatus", "RpcGetValue", "GcsConfigureCredentials",
    "GcsConfigureBlockCache",
})


def _tf_node(pb: _PB, off: int, n: int, fs: FileScan, member: str, where: str) -> None:
    op, node_name, output_stream = "", "", ""
    for f, w, v, ln in pb.fields(off, off + n):
        if w != 2:
            continue
        if f == 2:
            op = pb.text(v, ln, 256)
        elif f == 1:
            node_name = pb.text(v, ln, 256)
        elif f == 5:                                   # attr map entry
            key, val = "", None
            for f2, w2, v2, ln2 in pb.fields(v, v + ln):
                if f2 == 1 and w2 == 2:
                    key = pb.text(v2, ln2, 128)
                elif f2 == 2 and w2 == 2:
                    val = (v2, ln2)
            if key == "output_stream" and val:
                for f3, w3, v3, ln3 in pb.fields(val[0], val[0] + val[1]):
                    if f3 == 2 and w3 == 2:
                        output_stream = pb.text(v3, ln3, 512)
    _tf_judge(op, fs, member, f"{where} node {clean_text(node_name, 80)}",
              output_stream=output_stream)


def _tf_judge(op: str, fs: FileScan, member: str, where: str, output_stream: str = "") -> None:
    if not op:
        return
    ev = clean_text(op, 80)
    if op in TF_PYTHON_OPS:
        fs.add("OW-MDL-08", f"TensorFlow op {ev} in {where} calls a Python function "
                            f"registered in the serving process", member, ev)
    elif op in TF_FILE_OPS:
        fs.add("OW-MDL-07", f"TensorFlow op {ev} in {where} reads or writes files", member, ev)
    elif op in TF_NETWORK_OPS:
        fs.add("OW-MDL-07", f"TensorFlow op {ev} in {where} reaches the network", member, ev)
    elif op == "PrintV2" and output_stream.startswith("file://"):
        fs.add("OW-MDL-07", f"TensorFlow PrintV2 in {where} writes to "
                            f"{clean_text(output_stream, 120)}", member, "PrintV2:file")


def _tf_graphdef(pb: _PB, off: int, n: int, fs: FileScan, member: str, where: str) -> None:
    for f, w, v, ln in pb.fields(off, off + n):
        if w != 2:
            continue
        if f == 1:
            _tf_node(pb, v, ln, fs, member, where)
        elif f == 2:                                   # FunctionDefLibrary
            for f2, w2, v2, ln2 in pb.fields(v, v + ln):
                if f2 == 1 and w2 == 2:
                    _tf_function(pb, v2, ln2, fs, member)


def _tf_function(pb: _PB, off: int, n: int, fs: FileScan, member: str) -> None:
    fname = ""
    nodes: List[Tuple[int, int]] = []
    for f, w, v, ln in pb.fields(off, off + n):
        if w != 2:
            continue
        if f == 1:                                     # signature: OpDef
            for f2, w2, v2, ln2 in pb.fields(v, v + ln):
                if f2 == 1 and w2 == 2:
                    fname = pb.text(v2, ln2, 256)
        elif f == 3:
            nodes.append((v, ln))
    for v, ln in nodes:
        _tf_node(pb, v, ln, fs, member, f"function {clean_text(fname, 80) or '(unnamed)'}")


def _scan_savedmodel(blob: Blob, fs: FileScan, member: str, depth: int) -> None:
    fs.format, fs.executes = "tf-savedmodel", False
    pb = _PB(blob)
    end = blob.end
    try:
        for f, w, v, ln in pb.fields(0, end):
            if f == 2 and w == 2:                      # MetaGraphDef
                for f2, w2, v2, ln2 in pb.fields(v, v + ln):
                    if w2 != 2:
                        continue
                    if f2 == 2:
                        _tf_graphdef(pb, v2, ln2, fs, member, "graph")
                    elif f2 == 1:                      # MetaInfoDef
                        for f3, w3, v3, ln3 in pb.fields(v2, v2 + ln2):
                            if f3 == 2 and w3 == 2:    # stripped_op_list
                                for f4, w4, v4, ln4 in pb.fields(v3, v3 + ln3):
                                    if f4 == 1 and w4 == 2:
                                        for f5, w5, v5, ln5 in pb.fields(v4, v4 + ln4):
                                            if f5 == 1 and w5 == 2:
                                                _tf_judge(pb.text(v5, ln5, 256), fs, member,
                                                          "the stripped op list")
        fs.parsed = True
    except Malformed as e:
        fs.gap(member, f"does not parse as a TensorFlow SavedModel ({e})")


def _scan_graphdef(blob: Blob, fs: FileScan, member: str, depth: int) -> None:
    """A frozen TF1 graph (``*.pb``). A .pb that is not a GraphDef is some other protobuf:
    a note, not a gap — nothing claims it is a model."""
    fs.format, fs.executes = "tf-graphdef", False
    pb = _PB(blob)
    end = blob.end
    try:
        _tf_graphdef(pb, 0, end, fs, member, "graph")
        fs.parsed = True
    except Malformed as e:
        fs.format = "protobuf"
        fs.note(f"{member or fs.name}: not a TensorFlow graph ({e})")
        _probe_unclaimed(blob, fs, member, depth)


# ── ONNX (field numbers: onnx/onnx.proto) ─────────────────────────────────────────
#   ModelProto:  graph=7, opset_import=8, training_info=20, functions=25
#   GraphProto:  node=1, initializer=5, sparse_initializer=15
#   NodeProto:   op_type=4, domain=7, attribute=5
#   AttributeProto: t=5, g=6, tensors=10, graphs=11, sparse_tensor=22, sparse_tensors=23
#   TensorProto: dims=1, name=8, external_data=13 (StringStringEntryProto key=1 value=2),
#                data_location=14
#   SparseTensorProto: values=1, indices=2, dims=3
#   FunctionProto: name=1, node=7, domain=10;  TrainingInfoProto: initialization=1, algorithm=2
ONNX_STANDARD_DOMAINS = frozenset({"", "ai.onnx", "ai.onnx.ml", "ai.onnx.training",
                                   "ai.onnx.preview.training", "ai.onnx.preview"})
#: ONNX Runtime's own contrib operators: built into the runtime, no library is loaded.
ONNX_RUNTIME_DOMAINS = frozenset({"com.microsoft", "com.microsoft.nchwc",
                                  "com.microsoft.experimental", "com.ms.internal.nhwc",
                                  "com.microsoft.dml"})
_WIN_DRIVE = re.compile(r"^[A-Za-z]:")


def location_escapes(loc: str) -> str:
    """Why an external-data location leaves the model directory, or ''."""
    s = loc.replace("\\", "/")
    if "\x00" in s:
        return "contains a NUL byte"
    if "://" in s or s.startswith(("file:", "http:", "https:")):
        return "is a URI"
    if s.startswith("/") or _WIN_DRIVE.match(s):
        return "is an absolute path"
    if s.startswith("~"):
        return "names a home directory"
    if ".." in s.split("/"):
        return "climbs out with '..'"
    return ""


class _OnnxWalk:
    def __init__(self, pb: _PB, fs: FileScan, member: str) -> None:
        self.pb, self.fs, self.member = pb, fs, member
        self.usages: List[Tuple[str, str, str]] = []
        self.local_functions: Set[Tuple[str, str]] = set()

    def graph(self, off: int, n: int, where: str, nest: int) -> None:
        if nest > _PB.MAX_NEST:
            raise LimitHit(f"ONNX subgraphs nested deeper than {_PB.MAX_NEST}")
        for f, w, v, ln in self.pb.fields(off, off + n):
            if w != 2:
                continue
            if f == 1:
                self.node(v, ln, where, nest)
            elif f == 5:
                self.tensor(v, ln, where)
            elif f == 15:
                self.sparse(v, ln, where)

    def node(self, off: int, n: int, where: str, nest: int) -> None:
        op, domain = "", ""
        for f, w, v, ln in self.pb.fields(off, off + n):
            if w != 2:
                continue
            if f == 4:
                op = self.pb.text(v, ln, 256)
            elif f == 7:
                domain = self.pb.text(v, ln, 256)
            elif f == 5:
                self.attribute(v, ln, where, nest)
        self.usages.append((domain, op, where))

    def attribute(self, off: int, n: int, where: str, nest: int) -> None:
        for f, w, v, ln in self.pb.fields(off, off + n):
            if w != 2:
                continue
            if f in (5, 10):
                self.tensor(v, ln, f"{where} attribute")
            elif f in (6, 11):
                self.graph(v, ln, f"{where} subgraph", nest + 1)
            elif f in (22, 23):
                self.sparse(v, ln, f"{where} attribute")

    def sparse(self, off: int, n: int, where: str) -> None:
        for f, w, v, ln in self.pb.fields(off, off + n):
            if f in (1, 2) and w == 2:
                self.tensor(v, ln, where)
            elif f == 3:
                dims = self.pb.ints(w, v, v, ln)
                _, problem = _element_count(dims)
                if problem:
                    self.fs.add("OW-MDL-11", f"ONNX sparse tensor in {where} declares a "
                                             f"{problem}", self.member, f"sparse:{where}")

    def tensor(self, off: int, n: int, where: str) -> None:
        dims: List[int] = []
        name, ext, location_ext = "", {}, False
        for f, w, v, ln in self.pb.fields(off, off + n):
            if f == 1:
                dims.extend(self.pb.ints(w, v, v, ln))
            elif f == 8 and w == 2:
                name = self.pb.text(v, ln, 256)
            elif f == 13 and w == 2:
                k, val = "", ""
                for f2, w2, v2, ln2 in self.pb.fields(v, v + ln):
                    if f2 == 1 and w2 == 2:
                        k = self.pb.text(v2, ln2, 64)
                    elif f2 == 2 and w2 == 2:
                        val = self.pb.text(v2, ln2, 4096)
                ext[k] = val
            elif f == 14 and w == 0:
                location_ext = v == 1
        label = clean_text(name or "(unnamed)", 80)
        _, problem = _element_count(dims)
        if problem:
            self.fs.add("OW-MDL-11", f"ONNX tensor {label} in {where} declares a {problem}",
                        self.member, f"tensor:{label}")
        if len(dims) > 64:
            self.fs.add("OW-MDL-11", f"ONNX tensor {label} in {where} declares {len(dims)} "
                                     f"dimensions", self.member, f"rank:{label}")
        if ext or location_ext:
            loc = ext.get("location", "")
            if not loc:
                self.fs.note(f"{self.member or self.fs.name}: tensor {label} is external "
                             f"but names no location (the loader refuses it)")
            why = location_escapes(loc) if loc else ""
            if why:
                self.fs.add("OW-MDL-09", f"ONNX tensor {label} reads external data from "
                                         f"{clean_text(loc, 120)}, which {why}", self.member,
                            clean_text(loc, 120))
            for key in ("offset", "length"):
                if key in ext:
                    try:
                        num = int(ext[key])
                    except ValueError:
                        num = -1
                    if num < 0 or num > (1 << 48):
                        self.fs.add("OW-MDL-11", f"ONNX tensor {label} declares external "
                                                 f"{key} {clean_text(ext[key], 40)}",
                                    self.member, f"{key}:{label}")

    def function(self, off: int, n: int) -> None:
        name, domain = "", ""
        nodes = []
        for f, w, v, ln in self.pb.fields(off, off + n):
            if w != 2:
                continue
            if f == 1:
                name = self.pb.text(v, ln, 256)
            elif f == 10:
                domain = self.pb.text(v, ln, 256)
            elif f == 7:
                nodes.append((v, ln))
        self.local_functions.add((domain, name))
        for v, ln in nodes:
            self.node(v, ln, f"function {clean_text(name, 60)}", 0)

    def judge(self) -> None:
        for domain, op, where in self.usages:
            if domain in ONNX_STANDARD_DOMAINS or domain.startswith("ai.onnx."):
                continue
            if domain in ONNX_RUNTIME_DOMAINS or (domain, op) in self.local_functions:
                continue
            ev = clean_text(f"{domain}::{op}", 120)
            self.fs.add("OW-MDL-10", f"ONNX node {ev} in {where} needs a custom operator "
                                     f"library", self.member, ev)


def _scan_onnx(blob: Blob, fs: FileScan, member: str, depth: int) -> None:
    fs.format, fs.executes = "onnx", False
    pb = _PB(blob)
    walk = _OnnxWalk(pb, fs, member)
    end = blob.end
    try:
        for f, w, v, ln in pb.fields(0, end):
            if w != 2:
                continue
            if f == 7:
                walk.graph(v, ln, "graph", 0)
            elif f == 25:
                walk.function(v, ln)
            elif f == 20:
                for f2, w2, v2, ln2 in pb.fields(v, v + ln):
                    if f2 in (1, 2) and w2 == 2:
                        walk.graph(v2, ln2, "training graph", 0)
        fs.parsed = True
    except Malformed as e:
        fs.gap(member, f"does not parse as an ONNX model ({e})")
    finally:
        walk.judge()


# ═══════════════════════════════════════════════════════════════════════════════
#  safetensors (header only)
# ═══════════════════════════════════════════════════════════════════════════════
#: dtype -> bits, from safetensors/src/tensor.rs (Dtype::bitsize).
SAFETENSORS_DTYPE_BITS = {
    "BOOL": 8, "F4": 4, "F6_E2M3": 6, "F6_E3M2": 6, "U8": 8, "I8": 8, "F8_E5M2": 8,
    "F8_E4M3": 8, "F8_E8M0": 8, "F8_E4M3FNUZ": 8, "F8_E5M2FNUZ": 8, "I16": 16, "U16": 16,
    "F16": 16, "BF16": 16, "I32": 32, "U32": 32, "F32": 32, "C64": 64, "F64": 64,
    "I64": 64, "U64": 64,
}
SAFETENSORS_MAX_HEADER = 100_000_000       # tensor.rs MAX_HEADER_SIZE
_ST_REPORT = 10                            # tensor-level problems itemised per file


def _int_list(v) -> Optional[List[int]]:
    if not isinstance(v, list) or any(type(x) is not int for x in v):
        return None
    return v


def _scan_safetensors(blob: Blob, fs: FileScan, member: str, depth: int) -> None:
    fs.format, fs.executes = "safetensors", False
    lim = blob.budget.limits
    head = blob.read(0, 8)
    if len(head) < 8:
        if blob.whole:
            fs.parsed = True
            fs.add("OW-MDL-12", "file is shorter than the 8-byte header length", member,
                   "short")
            return
        raise blob.short(8)
    n = struct.unpack("<Q", head)[0]
    fs.parsed = True
    size = blob.size

    def bad(msg: str, ev: str) -> None:
        fs.add("OW-MDL-12", f"safetensors {msg}", member, ev)

    if n > SAFETENSORS_MAX_HEADER:
        bad(f"header length {n} exceeds the reference loader's {SAFETENSORS_MAX_HEADER}-byte "
            f"limit", "header-too-large")
        return
    if size is not None and 8 + n > size:
        bad(f"header length {n} runs past the end of the {size}-byte file",
            "header-past-end")
        return
    if n > lim.max_header:
        fs.gap(member, f"header of {n} bytes exceeds the {lim.max_header}-byte bound")
        return
    raw = blob.need(8, n)
    if not raw.startswith(b"{"):
        bad("header does not begin with '{'", "no-brace")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        bad("header is not UTF-8", "not-utf8")
        return
    dups: List[str] = []

    def pairs(items):
        keys = [k for k, _ in items]
        if len(set(keys)) != len(keys):
            dups.extend(sorted({k for k in keys if keys.count(k) > 1}))
        return dict(items)

    try:
        obj = json.loads(text, object_pairs_hook=pairs)
    except (ValueError, RecursionError) as e:
        bad(f"header is not valid JSON ({clean_text(type(e).__name__, 40)})", "not-json")
        return
    if dups:
        bad(f"header repeats key(s) {clean_text(dups[:5], 120)}: a parser keeping the "
            f"first and one keeping the last read different tensors", "duplicate-keys")
    if not isinstance(obj, dict):
        bad("header is not a JSON object", "not-object")
        return
    meta = obj.pop("__metadata__", None)
    if meta is not None:
        if not isinstance(meta, dict) or any(not isinstance(k, str) or not isinstance(v, str)
                                             for k, v in meta.items()):
            bad("__metadata__ is not a map of strings to strings", "metadata-shape")
        else:
            fs.note(f"{member or fs.name}: __metadata__ holds {len(meta)} entr"
                    f"{'y' if len(meta) == 1 else 'ies'} (untrusted text: checked for shape, "
                    f"not interpreted)")
    data_len = (size - 8 - n) if size is not None else None
    spans: List[Tuple[int, int, str]] = []
    problems = 0

    def tensor_bad(msg: str, ev: str) -> None:
        nonlocal problems
        problems += 1
        if problems <= _ST_REPORT:
            bad(msg, ev)

    for tname, info in obj.items():
        blob.budget.charge_entries()
        label = clean_text(tname, 80)
        if not isinstance(info, dict):
            tensor_bad(f"entry {label} is not an object", f"entry:{label}")
            continue
        dtype, shape, offs = info.get("dtype"), _int_list(info.get("shape")), \
            _int_list(info.get("data_offsets"))
        if dtype not in SAFETENSORS_DTYPE_BITS:
            tensor_bad(f"tensor {label} has unknown dtype {clean_text(dtype, 40)}",
                       f"dtype:{label}")
            continue
        if shape is None or any(d < 0 for d in shape):
            tensor_bad(f"tensor {label} shape is not a list of non-negative integers",
                       f"shape:{label}")
            continue
        if offs is None or len(offs) != 2 or offs[0] < 0 or offs[1] < offs[0]:
            tensor_bad(f"tensor {label} data_offsets are not [begin, end] with "
                       f"0 <= begin <= end", f"offsets:{label}")
            continue
        elements, problem = _element_count(shape)
        if problem:
            fs.add("OW-MDL-11", f"safetensors tensor {label} declares a {problem}", member,
                   f"tensor:{label}")
            continue
        bits = elements * SAFETENSORS_DTYPE_BITS[dtype]
        b, e = offs
        if bits % 8:
            tensor_bad(f"tensor {label} is {bits} bits, not a whole number of bytes",
                       f"misaligned:{label}")
        elif e - b != bits // 8:
            tensor_bad(f"tensor {label} is {dtype} x {clean_text(shape, 60)} = {bits // 8} "
                       f"bytes but its offsets span {e - b}", f"size:{label}")
        if data_len is not None and e > data_len:
            tensor_bad(f"tensor {label} offsets run to {e}, past the {data_len}-byte data "
                       f"section", f"past-end:{label}")
        spans.append((b, e, label))
    spans.sort()
    expected = 0
    for b, e, label in spans:
        if b < expected:
            tensor_bad(f"tensor {label} overlaps the tensor before it (starts at {b}, "
                       f"previous ends at {expected})", f"overlap:{label}")
        elif b > expected:
            tensor_bad(f"{b - expected}-byte hole before tensor {label}: bytes no tensor "
                       f"indexes", f"hole:{label}")
        expected = max(expected, e)
    if data_len is not None and expected < data_len:
        tensor_bad(f"{data_len - expected} trailing byte(s) after the last tensor are "
                   f"indexed by nothing (the format forbids it; it is where a second "
                   f"payload hides)", "trailing")
    if problems > _ST_REPORT:
        fs.note(f"{member or fs.name}: {problems} header problem(s); the first {_ST_REPORT} "
                f"are itemised")
    if data_len is None:
        fs.gap(member, "the file's total size is unknown, so whether its data section is "
                       "fully indexed was not checked")


# ═══════════════════════════════════════════════════════════════════════════════
#  GGUF (ggml-org/ggml docs/gguf.md, spec v3)
# ═══════════════════════════════════════════════════════════════════════════════
_GGUF_SCALAR = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
_GGUF_STRING, _GGUF_ARRAY = 8, 9
_GGUF_MAX_KEY = 65535                 # spec: keys are at most 65535 bytes
_GGUF_MAX_NAME = 64                   # spec: tensor names are at most 64 bytes
_GGUF_MAX_DIMS = 4                    # GGML_MAX_DIMS
_GGUF_MAX_TYPE = 64                   # ggml_type ids are < 44 today; headroom for new types
_GGUF_MAX_NEST = 3

#: Constructs a chat template uses only to reach Python's object model. Checked inside
#: Jinja delimiters only: the text between them is prompt text and may say anything.
_JINJA_BLOCK = re.compile(r"\{\{(.*?)\}\}|\{%(.*?)%\}", re.S)
TEMPLATE_PATTERNS: Tuple[Tuple["re.Pattern[str]", str], ...] = (
    (re.compile(r"__(?:class|base|bases|mro|subclasses|globals|builtins|import|init|"
                r"getattribute|dict|code|closure|reduce|reduce_ex|loader|spec|self)__"),
     "Python object-model introspection"),
    (re.compile(r"\.\s*_{1,2}[A-Za-z]"), "access to a private or dunder attribute"),
    (re.compile(r"\|\s*attr\b|\battr\s*\("), "the attr filter (attribute access by a "
                                             "computed name)"),
    (re.compile(r"\\x5[fF]|\\u005[fF]|\\U0000005[fF]|\\137"), "an escaped underscore"),
    (re.compile(r"\b(?:lipsum|cycler|joiner|_TemplateReference)\b|\bself\s*\.\s*_"),
     "a Jinja global used as a foothold into Python"),
    (re.compile(r"\b(?:popen|subprocess|__import__|import_module|getattr|os\s*\.\s*\w+)\b|"
                r"\.\s*system\s*\(|\b(?:eval|exec)\s*\("), "a code-execution name"),
    (re.compile(r"['\"]_+['\"]\s*[~+*]|[~+]\s*['\"]_"),
     "a name assembled from underscores"),
    (re.compile(r"\|\s*format\s*\([^)]*\b95\b"), "an underscore built from its character code"),
)
_TEMPLATE_STATEMENT = re.compile(r"^\s*-?\s*(?:import|from|include|extends)\b")


def template_findings(template: str) -> List[Tuple[str, str]]:
    """(what, construct) for each code-execution construct inside the template's Jinja
    blocks. Pattern-based: a construct it does not know is not found."""
    out: List[Tuple[str, str]] = []
    for m in _JINJA_BLOCK.finditer(template):
        expr, stmt = m.group(1), m.group(2)
        body = expr if expr is not None else stmt
        if stmt is not None and _TEMPLATE_STATEMENT.search(stmt):
            out.append(("a template-loading statement", stmt.strip()[:80]))
        for pat, what in TEMPLATE_PATTERNS:
            hit = pat.search(body)
            if hit:
                out.append((what, body[max(0, hit.start() - 20):hit.end() + 30].strip()))
    return out


class _GGUF:
    def __init__(self, blob: Blob, fs: FileScan, member: str) -> None:
        self.blob, self.fs, self.member = blob, fs, member
        self.cur = _Cursor(blob)
        self.e = "<"
        self.end = blob.end

    def bad(self, msg: str, ev: str) -> None:
        self.fs.add("OW-MDL-14", f"GGUF {msg}", self.member, ev)

    def u32(self) -> int:
        return struct.unpack(self.e + "I", self.cur.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(self.e + "Q", self.cur.take(8))[0]

    def left(self) -> int:
        return self.end - self.cur.pos

    def length(self, what: str, cap: Optional[int] = None) -> int:
        n = self.u64()
        if n > self.left():
            self.bad(f"{what} length {n} runs past the end of the file", f"len:{what}")
            raise _GgufStop()
        if cap is not None and n > cap:
            self.bad(f"{what} length {n} exceeds the format's {cap}-byte limit",
                     f"cap:{what}")
            raise _GgufStop()
        return n

    def string_skip(self, what: str) -> None:
        self.cur.skip(self.length(what))

    def value(self, vtype: int, key: str, nest: int) -> None:
        if vtype in _GGUF_SCALAR:
            raw = self.cur.take(_GGUF_SCALAR[vtype])
            if vtype == 7 and raw[0] > 1:
                self.bad(f"boolean {clean_text(key, 60)} holds {raw[0]}", f"bool:{key}")
            if key == "general.alignment" and vtype == 4:
                a = struct.unpack(self.e + "I", raw)[0]
                if a == 0 or a % 8:
                    self.bad(f"general.alignment is {a}, not a non-zero multiple of 8",
                             "alignment")
            return
        if vtype == _GGUF_STRING:
            if key.startswith("tokenizer.chat_template"):
                self.template(key)
            else:
                self.string_skip(f"value of {clean_text(key, 60)}")
            return
        if vtype == _GGUF_ARRAY:
            if nest >= _GGUF_MAX_NEST:
                self.bad(f"arrays nested deeper than {_GGUF_MAX_NEST} in {clean_text(key, 60)}",
                         f"nest:{key}")
                raise _GgufStop()
            etype = self.u32()
            count = self.u64()
            if etype in _GGUF_SCALAR:
                size = _GGUF_SCALAR[etype]
                if count > self.left() // size:
                    self.bad(f"array {clean_text(key, 60)} declares {count} elements, more "
                             f"than the file holds", f"count:{key}")
                    raise _GgufStop()
                self.blob.budget.charge_entries(max(1, count // 4096))
                self.cur.skip(count * size)
                return
            if etype not in (_GGUF_STRING, _GGUF_ARRAY):
                self.bad(f"array {clean_text(key, 60)} has unknown element type {etype}",
                         f"etype:{key}")
                raise _GgufStop()
            if count > self.left() // 8:
                self.bad(f"array {clean_text(key, 60)} declares {count} elements, more than "
                         f"the file holds", f"count:{key}")
                raise _GgufStop()
            charge = self.blob.budget.charge_entries
            for _ in range(count):
                charge()
                if etype == _GGUF_STRING:
                    self.string_skip(f"element of {clean_text(key, 60)}")
                else:
                    self.value(_GGUF_ARRAY, key, nest + 1)
            return
        self.bad(f"value type {vtype} of {clean_text(key, 60)} is not a GGUF type",
                 f"vtype:{key}")
        raise _GgufStop()

    def template(self, key: str) -> None:
        lim = self.blob.budget.limits
        n = self.length(f"value of {clean_text(key, 60)}")
        raw = self.cur.take(min(n, lim.max_string))
        if n > lim.max_string:
            self.cur.skip(n - lim.max_string)
            self.fs.gap(self.member, f"{clean_text(key, 60)} is {n} bytes; only the first "
                                     f"{lim.max_string} were checked")
        text = raw.decode("utf-8", "replace")
        self.fs.note(f"{self.member or self.fs.name}: {clean_text(key, 60)} read "
                     f"({len(text)} characters, untrusted)")
        for what, construct in template_findings(text):
            self.fs.add("OW-MDL-13", f"{clean_text(key, 60)} contains {what}: "
                                     f"{clean_text(construct, 120)}", self.member,
                        f"{key}:{what}")

    def run(self) -> None:
        fs, cur = self.fs, self.cur
        fs.format, fs.executes = "gguf", False
        if cur.take(4) != b"GGUF":
            fs.gap(self.member, "named as GGUF but does not begin with the GGUF magic")
            return
        raw = cur.take(4)
        le, be = struct.unpack("<I", raw)[0], struct.unpack(">I", raw)[0]
        fs.parsed = True
        if le in (2, 3):
            self.e = "<"
        elif be in (2, 3):
            self.e = ">"
        elif le == 1:
            fs.gap(self.member, "GGUF version 1 is not parsed (current loaders refuse it)")
            return
        else:
            self.bad(f"version {le} is not one this format defines", "version")
            return
        tensors, kvs = self.u64(), self.u64()
        if kvs > self.left() // 12:
            self.bad(f"declares {kvs} metadata entries, more than the file could hold",
                     "kv-count")
            fs.gap(self.member, "metadata not walked past the malformed count")
            return
        if tensors > self.left() // 24:
            self.bad(f"declares {tensors} tensors, more than the file could hold",
                     "tensor-count")
            fs.gap(self.member, "metadata not walked past the malformed count")
            return
        try:
            for _ in range(kvs):
                self.blob.budget.charge_entries()
                klen = self.length("key", _GGUF_MAX_KEY)
                key = cur.take(klen).decode("utf-8", "replace")
                self.value(self.u32(), key, 0)
            for _ in range(tensors):
                self.blob.budget.charge_entries()
                nlen = self.length("tensor name")
                name = clean_text(cur.take(min(nlen, 256)).decode("utf-8", "replace"), 80)
                if nlen > 256:
                    cur.skip(nlen - 256)
                if nlen > _GGUF_MAX_NAME:
                    self.bad(f"tensor name of {nlen} bytes exceeds the format's "
                             f"{_GGUF_MAX_NAME}", f"name:{name}")
                n_dims = self.u32()
                if n_dims > _GGUF_MAX_DIMS:
                    self.bad(f"tensor {name} declares {n_dims} dimensions; GGML holds "
                             f"{_GGUF_MAX_DIMS}", f"ndims:{name}")
                    raise _GgufStop()
                dims = [self.u64() for _ in range(n_dims)]
                _, problem = _element_count(dims)
                if problem:
                    fs.add("OW-MDL-11", f"GGUF tensor {name} declares a {problem}",
                           self.member, f"tensor:{name}")
                ttype, offset = self.u32(), self.u64()
                if ttype >= _GGUF_MAX_TYPE:
                    self.bad(f"tensor {name} has type id {ttype}", f"type:{name}")
                if self.blob.size is not None and offset > self.blob.size:
                    self.bad(f"tensor {name} offset {offset} is past the end of the file",
                             f"offset:{name}")
        except _GgufStop:
            fs.gap(self.member, "metadata not walked past the malformed value")


class _GgufStop(Exception):
    """The header is malformed past this point (already reported)."""


def _scan_gguf(blob: Blob, fs: FileScan, member: str, depth: int) -> None:
    _GGUF(blob, fs, member).run()


# ═══════════════════════════════════════════════════════════════════════════════
#  Keras
# ═══════════════════════════════════════════════════════════════════════════════
KERAS_PACKAGES = frozenset({"keras", "keras_hub", "keras_cv", "keras_nlp", "tf_keras"})
#: Keras-internal names that fetch, load or touch files when a config is deserialized.
KERAS_GADGETS = frozenset({"get_file", "load_model", "load_weights", "save_model"})
#: TFOpLambda / SlicingOpLambda functions (tf.<function>) that leave the tensor world.
_TFOP_DANGEROUS = re.compile(r"(?:write_file|read_file|gfile|py_func|py_function|"
                             r"numpy_function|matching_files|print|save|load)", re.I)


def _keras_module(mod: str, node: dict, fs: FileScan, member: str) -> None:
    top = mod.split(".")[0]
    ref = node.get("registered_name") or (node.get("config") if
                                          node.get("class_name") == "function" else None) \
        or node.get("class_name") or ""
    ref = ref if isinstance(ref, str) else ""
    ev = clean_text(f"{mod}.{ref}" if ref else mod, 120)
    if top in KERAS_PACKAGES:
        if ref.split(">")[-1] in KERAS_GADGETS:
            fs.add("OW-MDL-06", f"Keras config calls {ev}, which fetches or loads files "
                                f"while the model is deserialized", member, ev)
        return
    why = _danger(mod, ref) if ref else ""
    if top in DANGEROUS_MODULES or top.lstrip("_") in DANGEROUS_MODULES or why or \
            top in ("builtins", "__builtin__", "_io", "io", "operator", "types"):
        fs.add("OW-MDL-06", f"Keras config references {ev}", member, ev)
    else:
        fs.add("OW-MDL-05", f"Keras config references {ev}, code outside Keras", member, ev)


def _keras_config(obj, fs: FileScan, member: str, budget: Budget) -> None:
    """Walk a Keras config (any version) iteratively, bounded."""
    fs.executes = True
    todo = [(obj, 0)]
    while todo:
        node, d = todo.pop()
        budget.charge_entries()
        if d > 200:
            fs.gap(member, "Keras config nested deeper than 200 levels")
            return
        if isinstance(node, list):
            todo.extend((x, d + 1) for x in node)
            continue
        if not isinstance(node, dict):
            continue
        cn = node.get("class_name")
        cfg = node.get("config")
        if cn == "__lambda__":
            fs.executable = True
            inner = cfg if isinstance(cfg, dict) else {}
            code = inner.get("code") or inner.get("value") or ""
            size = len(code) if isinstance(code, str) else len(json.dumps(code))
            fs.add("OW-MDL-04", f"Keras lambda carries {size} characters of serialized "
                                f"bytecode (Keras 3 '__lambda__')", member,
                   f"__lambda__@{d}:{size}")
        if cn == "Lambda" and isinstance(cfg, dict):
            fn = cfg.get("function")
            if cfg.get("function_type") == "lambda" or (
                    isinstance(fn, list) and fn and isinstance(fn[0], str)):
                fs.executable = True
                size = len(fn[0]) if isinstance(fn, list) and fn and isinstance(fn[0], str) \
                    else 0
                fs.add("OW-MDL-04", f"Keras Lambda layer {clean_text(cfg.get('name', ''), 60)} "
                                    f"carries {size} characters of serialized bytecode "
                                    f"(Keras 2 'function_type: lambda')", member,
                       f"Lambda:{clean_text(cfg.get('name', ''), 60)}")
        if cn in ("TFOpLambda", "SlicingOpLambda") and isinstance(cfg, dict):
            fn = cfg.get("function")
            if isinstance(fn, str) and _TFOP_DANGEROUS.search(fn):
                fs.add("OW-MDL-06", f"Keras {cn} wraps tf.{clean_text(fn, 80)}", member,
                       f"tfop:{clean_text(fn, 80)}")
        mod = node.get("module")
        if isinstance(mod, str) and mod:
            _keras_module(mod, node, fs, member)
        todo.extend((v, d + 1) for v in node.values() if isinstance(v, (dict, list)))


def _json_load(raw: bytes, what: str, fs: FileScan, member: str):
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        fs.gap(member, f"{what} does not parse as JSON ({type(e).__name__})")
        return None


_KERAS_ANCHORS = (b'{"class_name"', b'{"module"')
_H5_WINDOW = 64 * MiB


def _scan_hdf5(blob: Blob, fs: FileScan, member: str, depth: int) -> None:
    """Legacy Keras ``.h5``: HDF5 is NOT parsed. The model config is a JSON string stored
    uncompressed, so it is searched for as text: a Lambda found that way is real; its
    absence is not established, and the file is always reported NOT EVALUATED."""
    fs.format, fs.parsed = "hdf5", True
    budget = blob.budget
    window = min(blob.avail, _H5_WINDOW)
    found = tries = 0
    pos = 0
    tail = b""
    while pos < window and found < 16 and tries < 32:
        chunk = blob.read(pos, min(4 * MiB, window - pos))
        if not chunk:
            break
        hay = tail + chunk
        base = pos - len(tail)
        for anchor in _KERAS_ANCHORS:
            i = hay.find(anchor)
            while i >= 0 and found < 16 and tries < 32:
                tries += 1
                text = blob.read(base + i, min(4 * MiB, blob.avail - (base + i)))
                try:
                    obj, _ = json.JSONDecoder().raw_decode(text.decode("utf-8", "replace"))
                except (ValueError, RecursionError):
                    obj = None
                if isinstance(obj, dict) and ("class_name" in obj or "module" in obj):
                    found += 1
                    fs.format = "keras-h5"
                    _keras_config(obj, fs, member, budget)
                i = hay.find(anchor, i + 1)
        tail = chunk[-32:]
        pos += len(chunk)
    fs.gap(member, "HDF5 is not parsed (the standard library has no HDF5 reader): "
                   + ("the Keras model config was found as text and checked, but "
                      if found else "no Keras model config was found as text, and ")
                   + "the absence of a finding is not established")


def _scan_keras_metadata(blob: Blob, fs: FileScan, member: str, depth: int) -> None:
    """Keras 2 SavedModel ``keras_metadata.pb``: every length-delimited field that holds
    JSON is a layer's config. Recursion follows fields that parse as messages."""
    fs.format, fs.executes = "keras-metadata", True
    pb = _PB(blob)
    end = blob.end

    def walk(off: int, n: int, nest: int) -> None:
        for f, w, v, ln in pb.fields(off, off + n):
            if w != 2 or not ln:
                continue
            if pb.raw(v, 1) == b"{":
                obj = _json_load(pb.raw(v, min(ln, blob.budget.limits.max_member)),
                                 "a metadata JSON field", fs, member)
                if obj is not None:
                    _keras_config(obj, fs, member, blob.budget)
            elif nest < 8:
                try:
                    walk(v, ln, nest + 1)
                except Malformed:
                    pass
    try:
        walk(0, end, 0)
        fs.parsed = True
    except Malformed as e:
        fs.gap(member, f"does not parse as protobuf ({e})")


# ═══════════════════════════════════════════════════════════════════════════════
#  NumPy
# ═══════════════════════════════════════════════════════════════════════════════
_NPY_OBJECT = re.compile(r"['\"][|<>=]?O\d*['\"]")


def _scan_npy(blob: Blob, fs: FileScan, member: str, depth: int) -> None:
    fs.format, fs.executes = "npy", False
    head = blob.need(0, 10)
    major = head[6]
    if major == 1:
        hlen, start = struct.unpack("<H", head[8:10])[0], 10
    elif major in (2, 3):
        hlen, start = struct.unpack("<I", blob.need(8, 4))[0], 12
    else:
        fs.note(f"{member or fs.name}: .npy version {major} is not one numpy writes")
        return
    if hlen > 1 * MiB:
        fs.gap(member, f".npy header of {hlen} bytes exceeds the 1 MiB bound")
        return
    text = blob.need(start, hlen).decode("utf-8" if major == 3 else "latin-1", "replace")
    fs.parsed = True
    if not _NPY_OBJECT.search(text):
        return
    fs.executes = True
    fs.note(f"{member or fs.name}: object array; its payload is a pickle "
            f"(numpy.load runs it with allow_pickle=True)")
    off = start + hlen
    end = blob.size if blob.size is not None else blob.avail
    _scan_pickles(blob.view(off, max(0, end - off)), fs, member or "array", depth)


# ═══════════════════════════════════════════════════════════════════════════════
#  Archives: zip, gzip, tar
# ═══════════════════════════════════════════════════════════════════════════════
PICKLE_SUFFIXES = (".pkl", ".pickle", ".joblib", ".dill")
#: Formats recognised by magic bytes alone, so a member is scanned whatever its name.
_CONTENT_KINDS = frozenset({"zip", "gzip", "bz2", "xz", "gguf", "hdf5", "npy",
                            "safetensors"})
TORCH_SUFFIXES = (".pt", ".pth", ".ckpt")
AMBIGUOUS_SUFFIXES = (".bin", ".model", ".dat", ".sav")
NESTED_MODEL_SUFFIXES = PICKLE_SUFFIXES + TORCH_SUFFIXES + (
    ".bin", ".safetensors", ".gguf", ".onnx", ".keras", ".npy", ".h5", ".hdf5", ".pb",
    ".tar", ".tar.gz", ".tgz", ".zip", ".npz")


def path_escapes(name: str) -> bool:
    n = name.replace("\\", "/")
    return n.startswith("/") or bool(_WIN_DRIVE.match(n)) or ".." in n.split("/")


def _zip_eocd(blob: Blob) -> Optional[Tuple[int, int]]:
    """(entries, central directory size) from the end record, found the way zipfile
    finds it (the LAST signature in the final 64 KiB + 22 bytes), or None."""
    size = blob.avail
    tail_len = min(size, 65535 + 22)
    tail = blob.read(size - tail_len, tail_len)
    i = tail.rfind(b"PK\x05\x06")
    if i < 0 or len(tail) - i < 22:
        return None
    _sig, _d, _cd, _nd, entries, cd_size, cd_off, _c = struct.unpack("<4sHHHHIIH",
                                                                     tail[i:i + 22])
    if (entries == 0xFFFF or cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF) and i >= 20 \
            and tail[i - 20:i - 16] == b"PK\x06\x07":
        z64 = struct.unpack("<Q", tail[i - 12:i - 4])[0]
        rec = blob.read(z64, 56)
        if len(rec) == 56 and rec[:4] == b"PK\x06\x06":
            entries, cd_size = struct.unpack("<QQ", rec[32:48])
    return entries, cd_size


def _zip_refusal(blob: Blob, eocd: Tuple[int, int], lim: Limits) -> str:
    """Why this zip's directory is not handed to ``zipfile``, or "". The end record's
    entry count is the archive's own claim, and ``zipfile`` does not read it: it parses
    records until the directory's declared SIZE is used up. So the size is bounded first,
    and where it could hold more records than the member bound they are counted here,
    from their signatures and length fields, stopping one past the bound."""
    entries, cd_size = eocd
    if entries > lim.max_members:
        return f"zip declares {entries} members, more than the {lim.max_members} bound"
    if cd_size > 64 * MiB:
        return f"zip central directory of {cd_size} bytes exceeds the 64 MiB bound"
    if cd_size // 46 <= lim.max_members:
        return ""
    size = blob.avail
    tail_len = min(size, 65535 + 22)
    tail_off = size - tail_len
    tail = blob.read(tail_off, tail_len)
    i = tail.rfind(b"PK\x05\x06")
    end = tail_off + i
    if i >= 20 and tail[i - 20:i - 16] == b"PK\x06\x07":
        end -= 76                                 # the zip64 end record and its locator
    pos, count = end - cd_size, 0
    if pos < 0:
        return "zip central directory is larger than the file"
    while pos + 46 <= end:
        rec = blob.read(pos, 46)
        if len(rec) < 46 or rec[:4] != b"PK\x01\x02":
            break                                 # zipfile stops (or refuses) here too
        count += 1
        if count > lim.max_members:
            return (f"zip directory holds more than the {lim.max_members}-member bound "
                    f"(its end record declares {entries})")
        nlen, xlen, clen = struct.unpack("<HHH", rec[28:34])
        pos += 46 + nlen + xlen + clen
    return ""


def _member_role(fn: str, kind: str) -> str:
    low = fn.lower()
    base = low.rsplit("/", 1)[-1]
    if kind == "keras":
        if base == "config.json" and "/" not in fn.strip("/"):
            return "keras-config"
        if low.endswith(".h5"):
            return "skip"                         # Keras 3 weights: no code path
    if low.endswith((".pkl", ".pickle")):
        return "pickle"
    if "/code/" in "/" + low and low.endswith(".py"):
        return "torchscript-code" if kind == "pytorch-zip" else "skip"
    if kind == "npz" and low.endswith(".npy"):
        return "model"
    if low.endswith(NESTED_MODEL_SUFFIXES) or base in ("saved_model.pb", "keras_metadata.pb"):
        return "model"
    return "skip"


def _blob_file(blob: Blob):
    if blob._fh is not None and blob._base == 0:
        return blob._fh
    if blob._mv is not None:
        return io.BytesIO(blob._mv[blob._base:blob._base + blob.avail])
    raise Malformed("no readable data")


def _dispatch_member(data: bytes, declared: int, fn: str, fs: FileScan, member: str,
                     depth: int, role: str, budget: Budget) -> None:
    where = _where(member, fn)
    sub = Blob.of_bytes(data, budget, size=declared)
    try:
        if role == "sniffed":
            _scan_into(sub, "", fs, where, depth + 1, probe=True)
        elif role == "pickle":
            fs.executes = True
            _scan_pickles(sub, fs, where, depth + 1)
        elif role == "keras-config":
            obj = _json_load(data, "config.json", fs, where)
            if obj is not None:
                _keras_config(obj, fs, where, budget)
                fs.parsed = True
            if not sub.whole:
                fs.gap(where, f"config.json read to {len(data)} of {declared} bytes")
        else:
            _scan_into(sub, fn, fs, where, depth + 1)
    except Bomb as e:
        fs.add("OW-MDL-16", f"{clean_text(fn, 120)}: {e}", where, "bomb")
        fs.gap(where, str(e))
    except ScanStop as e:
        fs.gap(where, str(e))


def _zip_overlapping(infos, start_dir: Optional[int]) -> set:
    """The members whose data runs into the next entry, read off the central directory.

    zipfile reports overlapping entries only from Python 3.12.2 / 3.11.8 / 3.10.14
    (CVE-2024-0450). On an older interpreter it reads on in silence, so the bomb shape
    went unreported and the scan came back complete: a false clean that depended on
    the host's patch level. This check needs no interpreter support. A member's data
    starts after a local header of at least 30 bytes plus its name and runs for its
    compressed size; if that end passes the next member's header (or, for the last one,
    the central directory), the two overlap. Only the parts every local header must
    hold are counted, so an archive that merely carries extra fields is never flagged."""
    spans = sorted(infos, key=lambda i: i.header_offset)
    out = set()
    for i, info in enumerate(spans):
        nxt = spans[i + 1].header_offset if i + 1 < len(spans) else start_dir
        if nxt is None:
            continue
        end = info.header_offset + 30 + len(info.orig_filename.encode("utf-8", "replace")) \
            + info.compress_size
        if end > nxt:
            out.add(id(info))
    return out


def _scan_zip(blob: Blob, fs: FileScan, member: str, depth: int, name: str = "") -> None:
    budget = blob.budget
    lim = budget.limits
    if depth >= lim.max_depth:
        fs.gap(member, f"archive nested deeper than {lim.max_depth} levels not examined")
        return
    if not blob.whole:
        _zip_local_walk(blob, fs, member, depth, name)
        return
    eocd = _zip_eocd(blob)
    if eocd is None:
        fs.gap(member, "no zip central directory; members walked from their local headers")
        _zip_local_walk(blob, fs, member, depth, name)
        return
    entries, cd_size = eocd
    refused = _zip_refusal(blob, eocd, lim)
    if refused:
        fs.gap(member, refused)
        return
    budget.charge_read(cd_size)
    try:
        zf = zipfile.ZipFile(_blob_file(blob))
        infos = zf.infolist()
    except Exception as e:                           # noqa: BLE001 - a gap, never clean
        fs.gap(member, f"zip directory does not parse ({type(e).__name__}: "
                       f"{clean_text(e, 120)})")
        return
    if len(infos) > lim.max_members:
        zf.close()
        fs.gap(member, f"zip directory holds {len(infos)} members, more than the "
                       f"{lim.max_members} bound")
        return
    names = [i.filename for i in infos]
    if any(n.rsplit("/", 1)[-1] == "config.json" and n.count("/") == 0 for n in names) and \
            (name.lower().endswith(".keras") or "metadata.json" in names):
        kind = "keras"
    elif any(n.endswith("data.pkl") for n in names):
        kind = "pytorch-zip"
    elif name.lower().endswith(".npz") or (names and all(n.endswith(".npy") for n in names)):
        kind = "npz"
    else:
        kind = "zip"
    if not member:
        fs.format = kind
    if kind in ("pytorch-zip",):
        fs.executes = True
    scanned, code = 0, 0
    overlapping = _zip_overlapping(infos, zf.start_dir)
    with zf:
        for info in infos:
            fs.members += 1
            fn = info.filename
            if path_escapes(fn):
                fs.add("OW-MDL-15", f"zip member {clean_text(fn, 120)} escapes the extraction "
                                    f"directory", member, clean_text(fn, 120))
            if info.is_dir():
                continue
            role = _member_role(fn, kind)
            if role == "torchscript-code":
                code += 1
                continue
            if role == "skip":
                continue
            where = _where(member, fn)
            if info.flag_bits & 0x1:
                fs.gap(where, "encrypted member not read")
                continue
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED,
                                          zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
                fs.gap(where, f"compression method {info.compress_type} not supported")
                continue
            if info.file_size > 8 * MiB and \
                    info.file_size > lim.max_ratio * max(info.compress_size, 1):
                fs.add("OW-MDL-16", f"zip member {clean_text(fn, 120)} declares "
                                    f"{info.file_size} bytes from {info.compress_size} "
                                    f"compressed (ratio over {lim.max_ratio})", member,
                       clean_text(fn, 120))
                fs.gap(where, "decompression bomb: not inflated")
                continue
            want = min(info.file_size, lim.max_member)
            # zipfile reports overlapping entries (the quoted-overlap bomb shape) as a
            # WARNING on some Python versions and an exception on others; both are caught,
            # and the member is read anyway because the inflate budget bounds it.
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                try:
                    budget.charge_inflate(want)
                    with zf.open(info) as fh:
                        data = fh.read(want)
                    err: Optional[Exception] = None
                except LimitHit as e:
                    fs.gap(where, str(e))
                    continue
                except Exception as e:               # noqa: BLE001 - a gap, never clean
                    err = e
            if id(info) in overlapping or err is not None and "overlap" in str(err).lower() \
                    or any("overlap" in str(w.message).lower() for w in caught):
                fs.add("OW-MDL-16", f"zip member {clean_text(fn, 120)} overlaps another "
                                    f"entry (the overlapping-entry bomb shape)", member,
                       clean_text(fn, 120))
                if err is None and not caught:
                    # An interpreter without the CVE-2024-0450 check read it in silence;
                    # one with it refuses the member. Either way its bytes are shared
                    # with another entry, so what it holds is not established.
                    fs.gap(where, "member overlaps another entry; read as declared, "
                                  "its content not established")
            if err is not None:
                fs.gap(where, f"member not readable ({type(err).__name__})")
                continue
            scanned += 1
            _dispatch_member(data, info.file_size, fn, fs, member, depth, role, budget)
    if code:
        fs.gap(member, f"{code} TorchScript code file(s) under code/ not analysed")
    if kind == "keras" and not any(n.rsplit("/", 1)[-1] == "config.json" for n in names):
        fs.gap(member, "Keras archive without config.json")
    if not scanned and not code:
        what = "holds no member this scanner recognises as a model"
        if kind != "zip" or name.lower().endswith(TORCH_SUFFIXES + (".bin", ".keras")):
            fs.gap(member, what)
        else:
            fs.note(f"{member or fs.name}: zip {what}")
    if kind == "pytorch-zip":
        fs.parsed = fs.parsed or scanned > 0


def _zip_local_walk(blob: Blob, fs: FileScan, member: str, depth: int, name: str) -> None:
    """A zip whose central directory is not in hand (a ranged prefix, or a damaged
    archive): members are walked from their local headers. Never complete."""
    budget = blob.budget
    lim = budget.limits
    pos, count = 0, 0
    reason = ""
    if not member and fs.format == "unknown":
        fs.format = "zip"
    try:
        while True:
            hdr = blob.read(pos, 30)
            if len(hdr) < 30 or hdr[:4] != b"PK\x03\x04":
                reason = "the next record is not a local file header"
                break
            (_sig, _ver, flags, method, _t, _d, _crc, csize, usize, nlen,
             xlen) = struct.unpack("<4sHHHHHIIIHH", hdr)
            fn = blob.need(pos + 30, nlen).decode("utf-8", "replace")
            extra = blob.need(pos + 30 + nlen, xlen)
            if csize == 0xFFFFFFFF or usize == 0xFFFFFFFF:
                j = 0
                while j + 4 <= len(extra):
                    hid, hsz = struct.unpack("<HH", extra[j:j + 4])
                    if hid == 1 and hsz >= 16:
                        usize, csize = struct.unpack("<QQ", extra[j + 4:j + 20])
                        break
                    j += 4 + hsz
            data_off = pos + 30 + nlen + xlen
            count += 1
            fs.members += 1
            if count > lim.max_members:
                raise LimitHit(f"more than {lim.max_members} zip members")
            if path_escapes(fn):
                fs.add("OW-MDL-15", f"zip member {clean_text(fn, 120)} escapes the extraction "
                                    f"directory", member, clean_text(fn, 120))
            if flags & 0x08 and csize == 0:
                reason = (f"member {clean_text(fn, 80)} uses a data descriptor, so its size "
                          f"is not in its local header")
                break
            role = _member_role(fn, "pytorch-zip" if fn.endswith("data.pkl") else "zip")
            if role not in ("skip", "torchscript-code") and not flags & 0x1:
                want = min(usize, lim.max_member)
                if method == 0:
                    data = blob.read(data_off, min(csize, want))
                elif method == 8:
                    data = _inflate_raw(blob, data_off, csize, want, budget)
                else:
                    data = None
                    fs.gap(_where(member, fn), f"compression method {method} not walked")
                if data is not None:
                    if not member and fs.format in ("zip", "unknown") and \
                            fn.endswith("data.pkl"):
                        fs.format, fs.executes = "pytorch-zip", True
                    _dispatch_member(data, usize, fn, fs, member, depth, role, budget)
            pos = data_off + csize
    except Bomb as e:
        fs.add("OW-MDL-16", str(e), member, "bomb")
        reason = str(e)
    except ScanStop as e:
        reason = str(e)
    fs.gap(member, f"zip walked from local headers only ({count} member(s)); stopped: "
                   f"{reason or 'end of the bytes read'}")


def _inflate_raw(blob: Blob, off: int, csize: int, want: int, budget: Budget) -> bytes:
    d = zlib.decompressobj(-15)
    out = bytearray()
    pos, end = off, off + csize
    lim = budget.limits
    while len(out) < want:
        data = d.unconsumed_tail
        if not data:
            if pos >= end:
                break
            data = blob.read(pos, min(1 << 16, end - pos))
            if not data:
                break
            pos += len(data)
        try:
            chunk = d.decompress(data, min(1 << 20, want - len(out)))
        except zlib.error as e:
            raise Malformed(f"deflate stream does not inflate ({e})") from None
        budget.charge_inflate(len(chunk))
        out += chunk
        if len(out) > 8 * MiB and len(out) > lim.max_ratio * max(pos - off, 1):
            raise Bomb(f"inflates past the {lim.max_ratio}:1 ratio bound")
        if d.eof:
            break
    return bytes(out)


def _decompressor(kind: str):
    if kind == "gzip":
        return zlib.decompressobj(16 + zlib.MAX_WBITS)
    if kind == "zlib":
        return zlib.decompressobj(zlib.MAX_WBITS)
    if kind == "bz2":
        return bz2.BZ2Decompressor()
    return lzma.LZMADecompressor(format=lzma.FORMAT_XZ)


class _Inflater:
    """Sequential reader over a compressed blob (gzip, zlib, bz2, xz): bounded output per
    call, ratio-checked, and multi-member for gzip. Every decompressor is asked for at
    most 1 MiB at a time, so a bomb is caught by its ratio before it is held."""

    def __init__(self, blob: Blob, kind: str = "gzip") -> None:
        self.blob = blob
        self.kind = kind
        self.budget = blob.budget
        self.inpos = 0
        self.d = _decompressor(kind)
        self.buf = bytearray()
        self.out_total = 0
        self.eof = False
        self.pending = b""

    def _tail(self) -> bytes:
        if self.kind in ("gzip", "zlib"):
            return self.d.unconsumed_tail
        return b""

    def _pump(self) -> None:
        lim = self.budget.limits
        if self.d.eof:
            rest = self.d.unused_data
            nxt = rest[:2] if rest else self.blob.read(self.inpos, 2)
            if self.kind != "gzip" or nxt[:2] != b"\x1f\x8b":
                self.eof = True                       # the end, or trailing padding
                return
            self.d = _decompressor("gzip")
            self.pending = rest
        if self.kind in ("bz2", "xz") and not self.d.needs_input:
            data = b""                                # drain what it already holds
        else:
            data = self._tail() or self.pending
            self.pending = b""
            if not data:
                data = self.blob.read(self.inpos, 1 << 16)
                self.inpos += len(data)
                if not data:
                    if not self.blob.whole:
                        raise self.blob.short(self.inpos + 1)
                    raise Malformed(f"{self.kind} stream ends before its end marker")
        try:
            out = self.d.decompress(data, 1 << 20)
        except (zlib.error, OSError, EOFError, lzma.LZMAError) as e:
            raise Malformed(f"{self.kind} data does not decompress ({e})") from None
        self.budget.charge_inflate(len(out))
        self.out_total += len(out)
        if self.out_total > 8 * MiB and self.out_total > lim.max_ratio * max(self.inpos, 1):
            raise Bomb(f"{self.kind} stream inflates past the {lim.max_ratio}:1 ratio bound")
        self.buf += out

    def read(self, n: int) -> bytes:
        while len(self.buf) < n and not self.eof:
            self._pump()
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def peek(self, n: int) -> bytes:
        while len(self.buf) < n and not self.eof:
            self._pump()
        return bytes(self.buf[:n])

    def skip(self, n: int) -> int:
        done = 0
        while done < n:
            if not self.buf:
                if self.eof:
                    break
                self._pump()
                continue
            k = min(n - done, len(self.buf))
            del self.buf[:k]
            done += k
        return done


class _RawStream:
    """The same interface over an uncompressed blob."""

    def __init__(self, blob: Blob) -> None:
        self.blob, self.pos = blob, 0

    def read(self, n: int) -> bytes:
        out = self.blob.read(self.pos, n)
        self.pos += len(out)
        if len(out) < n and not self.blob.whole:
            raise self.blob.short(self.pos + 1)
        return out

    def peek(self, n: int) -> bytes:
        return self.blob.read(self.pos, n)

    def skip(self, n: int) -> int:
        k = max(0, min(n, self.blob.avail - self.pos))
        self.pos += k
        if k < n and not self.blob.whole:
            raise self.blob.short(self.pos + 1)
        return k


def _tar_number(field: bytes) -> int:
    if field[:1] in (b"\x80", b"\xff"):
        n = int.from_bytes(field[1:], "big")
        if field[:1] == b"\xff":
            n -= 256 ** (len(field) - 1)
        return n
    s = field.split(b"\x00", 1)[0].strip(b" \x00")
    if not s:
        return 0
    if not re.fullmatch(rb"[0-7]+", s):
        raise Malformed(f"tar numeric field {clean_text(s, 20)} is not octal")
    return int(s, 8)


def _tar_checksum_ok(hdr: bytes) -> bool:
    stored = _tar_number(hdr[148:156])
    work = hdr[:148] + b" " * 8 + hdr[156:]
    return stored in (sum(work), sum(struct.unpack("512b", work)))


def _walk_tar(stream, fs: FileScan, member: str, depth: int, budget: Budget) -> None:
    lim = budget.limits
    count, code = 0, 0
    longname = longlink = ""
    pax: Dict[str, str] = {}
    if not member and fs.format in ("unknown", "gzip"):
        fs.format = "tar"
    while True:
        hdr = stream.read(512)
        if len(hdr) < 512:
            if hdr:
                raise Malformed("tar ends inside a header block")
            break
        if hdr == b"\x00" * 512:
            break
        if not _tar_checksum_ok(hdr):
            raise Malformed(f"tar header checksum mismatch at member {count + 1}")
        count += 1
        fs.members += 1
        if count > lim.max_members:
            raise LimitHit(f"more than {lim.max_members} tar members")
        typ = hdr[156:157]
        size = _tar_number(hdr[124:136])
        if size < 0:
            raise Malformed("negative tar member size")
        name = hdr[0:100].split(b"\x00", 1)[0].decode("utf-8", "replace")
        if hdr[257:262] == b"ustar":
            prefix = hdr[345:500].split(b"\x00", 1)[0].decode("utf-8", "replace")
            if prefix:
                name = prefix + "/" + name
        link = hdr[157:257].split(b"\x00", 1)[0].decode("utf-8", "replace")
        pad = (-size) % 512
        if typ in (b"L", b"K", b"x", b"g"):
            if size > 1 * MiB:
                raise LimitHit(f"tar extension header of {size} bytes exceeds 1 MiB")
            data = stream.read(size)
            stream.skip(pad)
            text = data.split(b"\x00", 1)[0].decode("utf-8", "replace")
            if typ == b"L":
                longname = text
            elif typ == b"K":
                longlink = text
            elif typ == b"x":
                pax = _pax_records(data)
            continue
        name = pax.get("path") or longname or name
        link = pax.get("linkpath") or longlink or link
        if "size" in pax:
            try:
                size = int(pax["size"])
                pad = (-size) % 512
            except ValueError:
                raise Malformed("pax size is not an integer") from None
            if size < 0:
                raise Malformed("negative tar member size")
        longname = longlink = ""
        pax = {}
        if path_escapes(name):
            fs.add("OW-MDL-15", f"tar member {clean_text(name, 120)} escapes the extraction "
                                f"directory", member, clean_text(name, 120))
        if typ in (b"1", b"2") and (path_escapes(link) or link.startswith("/")):
            fs.add("OW-MDL-15", f"tar {'hard' if typ == b'1' else 'symbolic'} link "
                                f"{clean_text(name, 80)} points to {clean_text(link, 80)}, "
                                f"outside the archive", member, clean_text(name, 120))
        regular = typ in (b"0", b"\x00", b"7")
        low = name.lower()
        if regular and ("/code/" in "/" + low or low.endswith(".py")):
            code += 1
        role = _member_role(name, "tar") if regular else "skip"
        if role == "skip" and regular and size and not low.endswith(".py"):
            # An archive is extracted and its files loaded by whatever the serving code
            # names, and a hard link gives a model's name to any member's bytes: a member
            # whose CONTENT is a model format is scanned whatever it is called.
            head = stream.peek(min(size, 4096))
            if sniff(head, "", size) in _CONTENT_KINDS or (
                    len(head) > 2 and head[0] == 0x80 and head[1] <= 5):
                role = "sniffed"
        if role in ("skip", "torchscript-code") or not regular:
            if stream.skip(size) < size:
                raise Malformed(f"tar ends inside member {clean_text(name, 80)}")
            stream.skip(pad)
            continue
        want = min(size, lim.max_member)
        data = stream.read(want)
        if len(data) < want or stream.skip(size - len(data)) < size - len(data):
            raise Malformed(f"tar ends inside member {clean_text(name, 80)}")
        stream.skip(pad)
        _dispatch_member(data, size, name, fs, member, depth, role, budget)
    if code:
        fs.note(f"{member or fs.name}: {code} file(s) under code/ or ending .py, which the "
                f"serving container runs by design (code/inference.py); source code is not "
                f"analysed here")


def _pax_records(data: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    pos = 0
    while pos < len(data):
        m = re.match(rb"(\d{1,8}) ", data[pos:pos + 9])
        if not m:
            break
        n = int(m.group(1))
        if n <= 0:
            break
        rec = data[pos + len(m.group(0)):pos + n]
        k, _, v = rec.rstrip(b"\n").partition(b"=")
        out[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
        pos += n
    return out


def _scan_tar(blob: Blob, fs: FileScan, member: str, depth: int) -> None:
    if depth >= blob.budget.limits.max_depth:
        fs.gap(member, "archive nested too deep")
        return
    fs.parsed = True
    try:
        _walk_tar(_RawStream(blob), fs, member, depth, blob.budget)
    except Bomb as e:
        fs.add("OW-MDL-16", str(e), member, "bomb")
        fs.gap(member, str(e))
    except ScanStop as e:
        fs.gap(member, f"tar not walked to its end ({e})")


_COMPRESSED_SUFFIX = {"gzip": (".gz", ".tgz"), "zlib": (".z", ".zlib"), "bz2": (".bz2",),
                      "xz": (".xz",)}


def _scan_gzip(blob: Blob, fs: FileScan, member: str, depth: int, name: str = "",
               kind: str = "gzip") -> None:
    lim = blob.budget.limits
    if depth >= lim.max_depth:
        fs.gap(member, "archive nested too deep")
        return
    fs.parsed = True
    if not member:
        fs.format = kind
    inf = _Inflater(blob, kind)
    try:
        head = inf.peek(512)
        if len(head) >= 262 and head[257:262] == b"ustar":
            if not member:
                fs.format = "tar.gz"
            _walk_tar(inf, fs, member, depth, blob.budget)
            return
        data = inf.read(lim.max_member)
        done = inf.eof and not inf.buf
        inner = name
        for suf in _COMPRESSED_SUFFIX[kind]:
            if name.lower().endswith(suf):
                inner = name[:-len(suf)] + (".tar" if suf == ".tgz" else "")
                break
        sub = Blob.of_bytes(data, blob.budget, size=None if not done else len(data),
                            whole=done)
        _scan_into(sub, inner, fs, _where(member, f"({kind}-decompressed)"), depth + 1)
    except Bomb as e:
        fs.add("OW-MDL-16", str(e), member, "bomb")
        fs.gap(member, str(e))
    except ScanStop as e:
        fs.gap(member, f"{kind} stream not read to its end ({e})")


# ═══════════════════════════════════════════════════════════════════════════════
#  Dispatch
# ═══════════════════════════════════════════════════════════════════════════════
_HDF5_SIG = b"\x89HDF\r\n\x1a\n"


def sniff(head: bytes, name: str = "", size: Optional[int] = None) -> str:
    """The format, from the first bytes; the name only where the bytes carry no magic.
    The bytes win where they disagree with the name: a ``.safetensors`` holding a pickle
    is a pickle, and trusting the name is how a scanner is talked out of a finding."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if not head:
        return "empty"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if head[:3] == b"BZh" and head[3:4].isdigit():
        return "bz2"
    if head[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if head[:4] == b"\x04\x22\x4d\x18":
        return "lz4"
    if len(head) >= 2 and head[0] == 0x78 and head[1] in (0x01, 0x5e, 0x9c, 0xda) and \
            base.endswith(PICKLE_SUFFIXES + (".z", ".zlib")):
        return "zlib"
    if head[:4] == b"GGUF":
        return "gguf"
    if any(head[o:o + 8] == _HDF5_SIG for o in (0, 512, 1024, 2048)):
        return "hdf5"
    if head[:6] == b"\x93NUMPY":
        return "npy"
    if head.startswith(b"version ") and b"git-lfs" in head[:64]:
        return "lfs-pointer"
    if len(head) >= 9 and head[8:9] == b"{":
        n = struct.unpack("<Q", head[:8])[0]
        if 2 <= n <= SAFETENSORS_MAX_HEADER and (
                (size is not None and 8 + n <= size) or
                (size is None and not looks_like_pickle(head))):
            return "safetensors"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    if (len(head) >= 2 and head[0] == 0x80 and head[1] <= 5) or looks_like_pickle(head):
        return "pickle"
    if base == "saved_model.pb":
        return "savedmodel"
    if base == "keras_metadata.pb":
        return "keras-metadata"
    if base.endswith(".pbtxt"):
        return "pbtxt"
    if base.endswith(".onnx"):
        return "onnx"
    if base.endswith(".pb"):
        return "graphdef"
    if base.endswith(".safetensors"):
        return "safetensors"
    if base.endswith(".gguf"):
        return "gguf"
    if base.endswith((".keras", ".npz")):
        return "zip"                      # zipfile-based loaders accept bytes before the zip
    if base.endswith((".h5", ".hdf5")):
        return "hdf5"
    if base.endswith(PICKLE_SUFFIXES + TORCH_SUFFIXES) or looks_like_pickle(head):
        return "pickle"
    if base.endswith(AMBIGUOUS_SUFFIXES):
        return "pickle?"
    return "unknown"


#: Suffixes that CLAIM a model format: a file named so whose bytes are none of them is a gap.
CLAIMED_SUFFIXES = PICKLE_SUFFIXES + TORCH_SUFFIXES + (
    ".safetensors", ".gguf", ".onnx", ".keras", ".h5", ".hdf5", ".npy", ".npz")


def _scan_into(blob: Blob, name: str, fs: FileScan, member: str, depth: int,
               probe: bool = False) -> None:
    head = blob.read(0, 4096)
    kind = sniff(head, name, blob.size)
    if kind == "empty":
        fs.note(f"{member or fs.name}: empty")
        if blob.whole:
            fs.parsed = True
        else:
            raise blob.short(1)
        return
    try:
        if kind == "zip":
            _scan_zip(blob, fs, member, depth, name)
        elif kind == "gzip":
            _scan_gzip(blob, fs, member, depth, name)
        elif kind == "tar":
            _scan_tar(blob, fs, member, depth)
        elif kind in ("zlib", "bz2", "xz"):
            _scan_gzip(blob, fs, member, depth, name, kind)
        elif kind == "lz4":
            fs.gap(member, "lz4-compressed: the standard library has no lz4 decoder, not read")
        elif kind in ("pickle", "pickle?"):
            if not member and fs.format == "unknown":
                fs.format = "pickle"
                fs.executes = True
            _scan_pickles(blob, fs, member, depth, probe=(kind == "pickle?" or probe))
            if kind == "pickle?" and not member and fs.pickles == 0 and not fs.issues \
                    and not fs.gaps_total:
                fs.format, fs.executes = "unknown", None
        elif kind == "safetensors":
            if looks_like_pickle(head):
                # Its first eight bytes are both a header length and a pickle opening (a
                # polyglot): pickle.load and torch.load read the same file as a pickle. The
                # pickle is read first, because the header may lie past a ranged read.
                fs.note(f"{member or fs.name}: the bytes also open as a pickle; scanned as both")
                _scan_pickles(blob, fs, member, depth, probe=True)
            _scan_safetensors(blob, fs, member, depth)
        elif kind == "gguf":
            _scan_gguf(blob, fs, member, depth)
        elif kind == "onnx":
            _scan_onnx(blob, fs, member, depth)
        elif kind == "savedmodel":
            _scan_savedmodel(blob, fs, member, depth)
        elif kind == "graphdef":
            _scan_graphdef(blob, fs, member, depth)
        elif kind == "keras-metadata":
            _scan_keras_metadata(blob, fs, member, depth)
        elif kind == "hdf5":
            _scan_hdf5(blob, fs, member, depth)
        elif kind == "npy":
            _scan_npy(blob, fs, member, depth)
        elif kind == "lfs-pointer":
            fs.format = "lfs-pointer"
            fs.gap(member, "a Git LFS pointer: the model itself is not in the checkout "
                           "(run git lfs pull before scanning)")
        elif kind == "pbtxt":
            fs.format = "pbtxt"
            fs.gap(member, "text-format protobuf is not parsed")
        elif name.lower().endswith(CLAIMED_SUFFIXES):
            fs.gap(member, "its name claims a model format its bytes do not match")
            _probe_unclaimed(blob, fs, member, depth)
        elif any(name.lower().endswith(c) and name.lower()[:-len(c)].endswith(CLAIMED_SUFFIXES)
                 for c in (".gz", ".z", ".zlib", ".bz2", ".xz", ".lzma", ".lz4")):
            # model.pkl.lzma: named as a compressed model, in a compression not decoded
            # here (legacy .lzma has no magic) or not the one its suffix names.
            fs.gap(member, "its name claims a compressed model, but its bytes are not a "
                           "compression this scan decodes; not read")
            _probe_unclaimed(blob, fs, member, depth)
        else:
            fs.note(f"{member or fs.name}: not a recognised model format")
            _probe_unclaimed(blob, fs, member, depth)
    finally:
        # Whatever the first reader concluded (or raised), a zip behind it is read too.
        if kind not in ("zip", "gzip", "zlib", "bz2", "xz", "tar", "empty") and blob.whole:
            try:
                _scan_appended_zip(blob, fs, member, depth, name)
            except ScanStop as e:
                fs.gap(_where(member, "(appended zip)"), str(e))


def _probe_unclaimed(blob: Blob, fs: FileScan, member: str, depth: int) -> None:
    """Bytes no format claimed, read as a pickle anyway: ``pickle.load`` asks no file for
    its name or a magic number, and a protocol 0 or 1 stream has none (it may open with
    MARK, a string or an INST). The probe runs on a scratch record and is kept only when
    it found something a loader would act on: a dangerous callable, or a stream that ran
    to its STOP and resolved a global. A text file that happens to begin with an opcode
    letter is neither, and stays "not a model"."""
    tmp = FileScan(name=fs.name, limits=fs.limits)
    try:
        _scan_pickles(blob, tmp, member, depth, probe=True)
    except ScanStop:
        pass
    if not (tmp.worst >= _SEV_RANK["HIGH"] or (tmp.pickles and tmp.globals_total)):
        return
    fs.note(f"{member or fs.name}: no format claims these bytes, but they read as a pickle "
            f"stream; scanned as one")
    if not member:
        fs.format = "pickle"
    fs.executes, fs.parsed = True, True
    fs.pickles += tmp.pickles
    fs.executable = fs.executable or tmp.executable
    fs.opcodes |= tmp.opcodes
    for g in sorted(tmp.globals):
        fs.note_global(g)
    dropped = tmp.issues_total - len(tmp.issues)
    for i in tmp.issues:
        fs.add(i.rule, i.message, i.member, i.evidence)
    fs.worst = max(fs.worst, tmp.worst)
    fs.issues_total += dropped
    for g in tmp.gaps:
        fs.gap("", g)


def _scan_appended_zip(blob: Blob, fs: FileScan, member: str, depth: int, name: str) -> None:
    """A zip appended to (or behind) another format: torch and numpy read the first
    bytes, but zipfile-based loaders (Keras, anything calling zipfile.ZipFile) read the
    end record, so a polyglot is two models. The zip half is scanned when zipfile itself
    can read its directory; four stray bytes in a tensor are not a zip."""
    if blob.avail < 22 or depth >= blob.budget.limits.max_depth:
        return
    eocd = _zip_eocd(blob)
    if eocd is None:
        return
    refused = _zip_refusal(blob, eocd, blob.budget.limits)
    if refused:
        # Bytes that end in a zip end record too large to open: a zip-based loader would
        # read them, this scan did not.
        fs.gap(_where(member, "(appended zip)"), refused)
        return
    try:
        with zipfile.ZipFile(_blob_file(blob)) as z:
            if not z.infolist():
                return
    except Exception:                                 # noqa: BLE001 - not a zip after all
        return
    fs.note(f"{member or fs.name}: a zip archive is appended; zip-based loaders read it, "
            f"so it was scanned as well")
    _scan_zip(blob, fs, _where(member, "(appended zip)"), depth + 1, name)


def _scan_top(blob: Blob, name: str, fs: FileScan) -> FileScan:
    try:
        _scan_into(blob, name, fs, "", 0)
    except Bomb as e:
        fs.add("OW-MDL-16", str(e), "", "bomb")
        fs.gap("", str(e))
    except ScanStop as e:
        fs.gap("", str(e))
    except (RecursionError, MemoryError) as e:
        fs.gap("", f"stopped: {type(e).__name__}")
    except Exception as e:                           # noqa: BLE001 - a gap, never a crash
        fs.gap("", f"scanner error ({type(e).__name__}: {clean_text(e, 120)})")
    return fs


def scan_bytes(data: bytes, name: str = "", total_size: Optional[int] = None,
               limits: Optional[Limits] = None) -> FileScan:
    """Scan an artifact held in memory. ``total_size`` None: ``data`` is the whole
    artifact; an int: the artifact's real size, of which ``data`` may be a prefix;
    ``UNKNOWN_SIZE``: a prefix of an artifact of unknown length."""
    budget = Budget(limits)
    data = bytes(data or b"")
    if total_size is None:
        blob = Blob.of_bytes(data, budget)
    elif total_size == UNKNOWN_SIZE:
        blob = Blob.of_bytes(data, budget, None, whole=False)
    else:
        blob = Blob.of_bytes(data, budget, max(int(total_size), len(data)))
    fs = FileScan(name=name, limits=budget.limits)
    return _scan_top(blob, name, fs)


def scan_file(path: str, name: Optional[str] = None,
              limits: Optional[Limits] = None) -> FileScan:
    """Scan one file on disk, reading only what each format needs."""
    budget = Budget(limits)
    fs = FileScan(name=name or path, limits=budget.limits)
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            fs.gap("", "not a regular file (a device, FIFO or socket is never opened)")
            return fs
        fh = open(path, "rb")
    except OSError as e:
        fs.gap("", f"not readable ({type(e).__name__})")
        return fs
    with fh:
        size = os.fstat(fh.fileno()).st_size
        blob = Blob(budget, fh=fh, avail=size, size=size)
        return _scan_top(blob, name or path, fs)


# ═══════════════════════════════════════════════════════════════════════════════
#  Trees, SARIF, CLI
# ═══════════════════════════════════════════════════════════════════════════════
MODEL_SUFFIXES = PICKLE_SUFFIXES + TORCH_SUFFIXES + (
    ".bin", ".safetensors", ".gguf", ".onnx", ".keras", ".h5", ".hdf5", ".npy", ".npz",
    ".pbtxt", ".tar.gz", ".tgz", ".tar", ".zip")
MODEL_NAMES = ("saved_model.pb", "keras_metadata.pb")
#: A model under one compression suffix is still a model (``model.pkl.gz``, joblib's
#: ``compress=`` output ``model.joblib.z``): the suffix is peeled once before the name is judged.
COMPRESSION_SUFFIXES = (".gz", ".z", ".zlib", ".bz2", ".xz", ".lzma", ".lz4")
#: How much of a file the walk reads to decide whether its CONTENT is a model.
_SNIFF_BYTES = 512
_SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".tox",
              ".mypy_cache", ".pytest_cache", ".terraform"}


def is_model_path(rel: str) -> bool:
    base = rel.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suf in COMPRESSION_SUFFIXES:
        if base.endswith(suf) and len(base) > len(suf):
            stem = base[:-len(suf)]
            if stem in MODEL_NAMES or stem.endswith(MODEL_SUFFIXES + AMBIGUOUS_SUFFIXES):
                return True
    return base in MODEL_NAMES or base.endswith(MODEL_SUFFIXES + AMBIGUOUS_SUFFIXES) or (
        base.endswith(".pb") and base not in ("fingerprint.pb",))


def content_is_model(head: bytes) -> bool:
    """Whether a file NOT named as a model opens as one of the formats that run code on
    load: a pickle (any protocol; the torch legacy form is one), a GGUF file (its chat
    template) or a NumPy array (object arrays hold a pickle). The walk asks this of every
    file its name did not select, because a pickle called ``weights`` or ``model.txt``
    loads exactly as one called ``model.pkl`` does. Archives are not opened on content
    alone: every zip and tarball in a source tree is not a model."""
    return looks_like_pickle(head) or head[:4] == b"GGUF" or head[:6] == b"\x93NUMPY"


@dataclass
class TreeResult:
    files: List[FileScan] = field(default_factory=list)
    gaps: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return not self.gaps and all(f.complete for f in self.files)


def scan_tree(root: str, limits: Optional[Limits] = None) -> TreeResult:
    """Every model file under ``root`` (or ``root`` itself, if a file): by name, and by
    content for a file whose name says nothing. A symlink out of the tree is not followed
    (it would scan something nobody asked about) and is a stated gap; one to a file inside
    the tree is scanned under the link's name."""
    lim = limits or DEFAULT_LIMITS
    res = TreeResult()
    if os.path.isfile(root):
        res.files.append(scan_file(root, os.path.basename(root), lim))
        return res
    found: List[str] = []
    unlisted = 0

    def gap(text: str) -> None:
        # The first 200 are named; the rest are counted, so a tree of a million links
        # cannot grow the report without bound and cannot read as complete either.
        nonlocal unlisted
        if len(res.gaps) < 200:
            res.gaps.append(clean_text(text, 300))
        else:
            unlisted += 1

    def unreadable(err: OSError) -> None:
        gap(f"{os.path.relpath(err.filename or root, root)}: "
            f"directory not readable ({type(err).__name__})")

    real_root = os.path.realpath(root)

    def note(text: str) -> None:
        if len(res.notes) < 200:
            res.notes.append(clean_text(text, 300))

    def inside(full: str) -> bool:
        real = os.path.realpath(full)
        return real.startswith(real_root.rstrip(os.sep) + os.sep) and os.path.isfile(real)

    for dirpath, dirnames, filenames in os.walk(root, onerror=unreadable, followlinks=False):
        for d in sorted(dirnames):
            rel_d = os.path.relpath(os.path.join(dirpath, d), root).replace("\\", "/")
            if d in _SKIP_DIRS:
                note(f"{rel_d}/: a dependency or tool directory, not walked")
            elif os.path.islink(os.path.join(dirpath, d)):
                note(f"{rel_d}/: a symbolic link to a directory, not followed")
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace("\\", "/")
            link = os.path.islink(full)
            if not is_model_path(rel):
                # The name does not say "model". The first bytes may: read them, from a
                # regular file only (a FIFO or device is never opened, a link never followed).
                if link:
                    if not inside(full):
                        note(f"{rel}: a symbolic link out of the scanned tree (or to "
                             f"nothing) whose name does not claim a model; not followed, "
                             f"its content was not checked")
                    continue
                try:
                    if not stat.S_ISREG(os.lstat(full).st_mode):
                        continue
                    with open(full, "rb") as fh:
                        head = fh.read(_SNIFF_BYTES)
                except OSError as e:
                    note(f"{rel}: not readable ({type(e).__name__}); its name does not "
                         f"claim a model and its content was not checked")
                    continue
                if not content_is_model(head):
                    continue
            elif link and not inside(full):
                # A link to a file in the tree is the tree's own content under another
                # name (the Hugging Face cache is laid out this way) and is scanned. One
                # that leaves the tree, or leads nowhere, is not followed: and a model the
                # loader would reach through it was not evaluated, which is a gap.
                gap(f"{rel}: a symbolic link out of the scanned tree (or to nothing); not "
                    f"followed, so the model behind it was not scanned")
                continue
            if len(found) >= lim.max_files:
                gap(f"{rel}: file budget of {lim.max_files} reached; not scanned")
                continue
            found.append(rel)
    if unlisted:
        res.gaps.append(f"{unlisted} more file(s) or link(s) not scanned, not listed here")
    for rel in found:
        res.files.append(scan_file(os.path.join(root, rel), rel, lim))
    return res


def to_sarif(res: TreeResult) -> dict:
    """SARIF 2.1.0 for the hub's SAST lane: CWE as a rule tag, a security-severity per
    rule, and incomplete coverage stated in the invocation so a partial scan cannot be
    read as a clean one."""
    results, used = [], set()
    notes: List[str] = []
    for fs in res.files:
        items = list(fs.issues)
        if fs.executes and not any(_SEV_RANK.get(i.severity, 0) >= 2 for i in items):
            items.append(Issue("OW-MDL-17", f"{fs.format} model: the format can execute code "
                                            f"on load", "", fs.format))
        for i in items:
            used.add(i.rule)
            sev = i.severity
            fp = hashlib.sha256(f"{i.rule}|{fs.name}|{i.member}|{i.evidence}".encode()).hexdigest()
            msg = i.message + (f" [in {clean_text(i.member, 160)}]" if i.member else "")
            results.append({
                "ruleId": i.rule, "level": _SARIF_LEVEL[sev],
                "message": {"text": msg[:1000]},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": fs.name}}}],
                "partialFingerprints": {"overwatchModel/v1": fp[:32]},
                "properties": {"severity": sev, "security-severity": _SECURITY_SEVERITY[sev],
                               "cwe": RULES[i.rule]["cwe"]},
            })
        if fs.issues_total > len(fs.issues):
            notes.append(f"{fs.name}: {fs.issues_total} findings, the first {len(fs.issues)} "
                         f"reported")
        for g in fs.gaps:
            notes.append(f"NOT EVALUATED {fs.name}: {g}")
        if fs.gaps_total > len(fs.gaps):
            notes.append(f"NOT EVALUATED {fs.name}: {fs.gaps_total - len(fs.gaps)} more gap(s)")
    for g in res.gaps:
        notes.append(f"NOT EVALUATED {g}")
    rules = [{
        "id": rid, "name": RULES[rid]["name"],
        "shortDescription": {"text": RULES[rid]["name"]},
        "fullDescription": {"text": RULES[rid]["help"]},
        "help": {"text": RULES[rid]["fix"]},
        "properties": {"tags": ["security", "model", f"external/cwe/{RULES[rid]['cwe'].lower()}"],
                       "security-severity": _SECURITY_SEVERITY[RULES[rid]["severity"]]},
    } for rid in sorted(used)]
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": TOOL_NAME, "version": TOOL_VERSION, "rules": rules}},
            "invocations": [{"executionSuccessful": res.complete,
                             "toolExecutionNotifications": [
                                 {"level": "warning", "message": {"text": n[:500]}}
                                 for n in notes]}],
            "results": results,
            "properties": {"overwatch": {"files_scanned": len(res.files),
                                         "complete": res.complete}},
        }],
    }


def exit_code(res: TreeResult, fail_on: str = "HIGH") -> int:
    """0 clean at the threshold and complete, 1 a finding at or above it, 2 incomplete."""
    floor = _SEV_RANK.get((fail_on or "HIGH").upper(), 3)
    if any(f.worst >= floor for f in res.files):
        return 1
    if floor <= _SEV_RANK["LOW"] and any(f.executes for f in res.files):
        return 1
    return 0 if res.complete else 2


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="cnapp_modelscan",
                                 description="Statically scan model files. Never loads them.")
    ap.add_argument("path", help="a model file, or a directory to walk")
    ap.add_argument("--sarif", help="write SARIF 2.1.0 here")
    ap.add_argument("--json", dest="json_out", help="write the JSON report here")
    ap.add_argument("--fail-on", default="HIGH", choices=SEVERITIES, type=str.upper)
    args = ap.parse_args(argv)
    if not os.path.exists(args.path):
        print(f"error: {clean_text(args.path)} does not exist", file=sys.stderr)
        return 2
    res = scan_tree(args.path)
    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as fh:
            json.dump(to_sarif(res), fh, indent=1)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({"tool": TOOL_NAME, "version": TOOL_VERSION, "complete": res.complete,
                       "gaps": res.gaps, "notes": res.notes,
                       "files": [f.summary() for f in res.files]}, fh, indent=1)
    for f in res.files:
        print(f"{f.verdict:10} {'complete' if f.complete else 'INCOMPLETE':10} "
              f"{f.format:15} {clean_text(f.name, 200)}")
        for i in f.issues:
            print(f"    {i.severity:8} {i.rule}  {clean_text(i.message, 300)}")
        for g in f.gaps:
            print(f"    NOT EVALUATED  {clean_text(g, 300)}")
    for g in res.gaps:
        print(f"NOT EVALUATED  {clean_text(g, 300)}")
    for n in res.notes:
        print(f"note  {clean_text(n, 300)}")
    print(f"{len(res.files)} model file(s) scanned, "
          f"{sum(f.issues_total for f in res.files)} finding(s), "
          f"{'complete' if res.complete else 'INCOMPLETE'}")
    return exit_code(res, args.fail_on)


if __name__ == "__main__":                            # pragma: no cover
    sys.exit(main())
