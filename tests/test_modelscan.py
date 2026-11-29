"""P5.3 — static model-file scanning (``engine/cnapp_modelscan.py``).

What this file defends, in order of how much it matters:

1. **Nothing is ever executed.** Every malicious sample would create a marker file if
   anything unpickled, imported or evaluated it; after scanning every one of them, through
   every container they can hide in, the marker does not exist. And structurally: the
   module imports no deserializer and calls none.
2. **The pickle reader is CPython's, not a guess at it.** Its opcode table is pinned to
   ``pickletools.opcodes``, its walk to ``pickletools.genops`` over a corpus of real
   streams, and its STACK_GLOBAL resolution to what CPython's own pickler emits, memo
   references included.
3. **A malicious model never reads as clean** — through memo tricks, decoys, protocol-1
   strings, dotted traversal, a second pickle, a nested pickle, a ranged prefix, or an
   archive.
4. **Every bound is a stated gap.** No reader allocates by a length the file declares.
5. **Each format has benign and malicious samples** (``tests/_model_fixtures.py``, which
   says which are hand-crafted and why).
"""
from __future__ import annotations

import ast
import collections
import inspect
import io
import json
import os
import pickle
import pickletools
import struct
import sys
import time
import tracemalloc
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _model_fixtures as F  # noqa: E402
import _os_caps as OSC  # noqa: E402
from engine import cnapp_modelscan as MS  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _short_id(v):
    """A parameter id that names a payload by its length, never by its bytes."""
    return f"{len(v)}B" if isinstance(v, (bytes, bytearray)) else None


def scan(data, name="", **kw):
    return MS.scan_bytes(data, name=name, **kw)


def rules(fs):
    return {i.rule for i in fs.issues}


# ═══════════════════════════════════════════════════════════════════════════════
#  1. Nothing is ever executed
# ═══════════════════════════════════════════════════════════════════════════════
def _every_malicious_sample():
    for label, data in F.all_protocol_payloads():
        yield f"{label}.pkl", data
    for name, data, verdict in F.corpus():
        if verdict == "MALICIOUS":
            yield name, data
    evil = F.evil_open()
    yield "nested-zip.pt", F.torch_zip(evil)
    yield "in-npz.npz", F.npz([("arr.npy", F.npy("|O", evil))])
    yield "in-tar.tar.gz", F.tar_gz([("model.pkl", evil)])
    yield "gz.pkl.gz", __import__("gzip").compress(evil)
    yield "legacy.pt", F.torch_legacy(evil)


def test_no_sample_is_executed_by_any_reader(tmp_path, monkeypatch):
    """The load-bearing test. Every payload creates MARKER if anything runs it."""
    monkeypatch.chdir(tmp_path)
    n = 0
    for name, data in _every_malicious_sample():
        MS.scan_bytes(data, name=name)
        p = tmp_path / ("f-" + name.replace("/", "_"))
        p.write_bytes(data)
        MS.scan_file(str(p), name)
        n += 1
        assert not os.path.exists(F.MARKER), f"{name} was executed by the scanner"
    MS.scan_tree(str(tmp_path))
    assert not os.path.exists(F.MARKER)
    assert n > 50


def _code_without_docstrings(mod) -> ast.Module:
    tree = ast.parse(inspect.getsource(mod))
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            b = node.body
            if b and isinstance(b[0], ast.Expr) and isinstance(b[0].value, ast.Constant) \
                    and isinstance(b[0].value.value, str):
                b.pop(0)
    return tree


_BANNED_IMPORTS = {"pickle", "_pickle", "cPickle", "marshal", "pickletools", "importlib",
                   "torch", "numpy", "tensorflow", "keras", "onnx", "h5py", "safetensors",
                   "gguf", "yaml", "dill", "joblib", "cloudpickle", "tarfile", "subprocess",
                   "ctypes", "socket", "urllib", "http", "runpy", "code", "jinja2",
                   "google", "engine"}
_BANNED_CALLS = {"eval", "exec", "compile", "__import__", "getattr", "setattr",
                 "breakpoint", "input"}


def test_the_scanner_imports_no_deserializer_and_calls_none():
    """Structural: no deserializer, framework, process or network module is imported,
    nothing is evaluated, and no ``engine.`` import exists (the image runs the file by
    path). Docstrings are stripped so the module can explain itself."""
    tree = _code_without_docstrings(MS)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                assert a.name.split(".")[0] not in _BANNED_IMPORTS, a.name
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in _BANNED_IMPORTS, node.module
        elif isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name):
                assert f.id not in _BANNED_CALLS, f"{f.id}() at line {node.lineno}"
            if isinstance(f, ast.Attribute) and f.attr in ("load", "loads", "Unpickler"):
                base = ast.unparse(f.value)
                assert base == "json", f"{base}.{f.attr}() at line {node.lineno}"
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert "Unpickler" not in names


def test_the_fixture_generator_never_loads_what_it_writes():
    import _model_fixtures
    tree = _code_without_docstrings(_model_fixtures)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr not in ("load", "loads", "Unpickler"), \
                f"{ast.unparse(node.func)} at line {node.lineno}"


# ═══════════════════════════════════════════════════════════════════════════════
#  2. The pickle reader is CPython's
# ═══════════════════════════════════════════════════════════════════════════════
def test_the_opcode_table_is_cpythons():
    assert MS.PICKLE_OPCODES == {ord(op.code): op.name for op in pickletools.opcodes}


class _WithState:
    def __init__(self):
        self.a, self.b = 1, [2, 3]


class _Slots:
    __slots__ = ("x",)

    def __init__(self):
        self.x = 5


def _benign_streams():
    shared = [1, 2]
    objs = [None, True, 1, -1, 255, 65536, 2 ** 40, 2 ** 200, 1.5, "s", "ü" * 300, b"b",
            b"x" * 300, bytearray(b"ba"), (1,), (1, 2), (1, 2, 3), tuple(range(10)),
            [1, [2, [3]]], {"a": {"b": "c"}}, {1, 2}, frozenset({3}),
            collections.OrderedDict(a=1), collections.defaultdict(list, a=[1]),
            [shared, shared], complex(1, 2), _WithState(), _Slots(),
            list(range(3000)), {str(i): i for i in range(1200)}, os.path.join]
    for proto in range(0, 6):
        for o in objs:
            if proto < 2 and isinstance(o, _Slots):
                continue
            yield proto, pickle.dumps(o, protocol=proto)
    import pickle as _p
    buf = []
    yield 5, _p.dumps(_p.PickleBuffer(b"oob"), protocol=5, buffer_callback=buf.append)


# Short ids: pytest puts the current test id in an environment variable, and a raw
# pickle of 3,000 list items is longer than the 32,767 characters Windows allows one.
@pytest.mark.parametrize("proto,data", list(_benign_streams()), ids=_short_id)
def test_the_walk_matches_genops(proto, data):
    """Same opcodes, same end offset, and the stream parses to its STOP."""
    budget = MS.Budget()
    blob = MS.Blob.of_bytes(data, budget)
    cur = MS._Cursor(blob)
    fs = MS.FileScan("x")
    MS._run_pickle(cur, fs, "", budget, [])
    ops = list(pickletools.genops(data))
    assert fs.opcodes == {op.name for op, _, _ in ops}
    assert cur.pos == ops[-1][2] + 1 == len(data)


@pytest.mark.parametrize("_label,data", list(F.all_protocol_payloads()))
def test_the_walk_matches_genops_on_payloads(_label, data):
    budget = MS.Budget()
    cur = MS._Cursor(MS.Blob.of_bytes(data, budget))
    fs = MS.FileScan("x")
    MS._run_pickle(cur, fs, "", budget, [])
    assert fs.opcodes == {op.name for op, _, _ in pickletools.genops(data)}


def test_stack_global_resolution_matches_what_cpython_emits():
    """CPython memoizes a module string and fetches it back with BINGET for the next
    global from the same module, so 'the two preceding strings' is wrong on ordinary
    pickles. The resolved set must equal what was pickled."""
    import json as _json
    obj = [os.path.join, os.path.split, collections.OrderedDict, _json.dumps, _json.loads,
           collections.Counter]
    for proto in (4, 5):
        fs = scan(pickle.dumps(obj, protocol=proto))
        want = {f"{f.__module__}.{f.__qualname__}" for f in obj}
        assert fs.globals == want, (proto, fs.globals ^ want)


def test_the_danger_table_names_what_pickle_actually_emits():
    import builtins
    import subprocess

    def emitted(fn):
        fs = scan(pickle.dumps(F.Reduce(fn), protocol=4))
        (g,) = fs.globals
        return g.split(".", 1)
    for fn in (open, os.popen, subprocess.Popen, builtins.eval, builtins.exec,
               builtins.__import__, os.system, builtins.getattr):
        mod, name = emitted(fn)
        assert name in MS.DANGEROUS_GLOBALS.get(mod, ()) or mod in MS.DANGEROUS_MODULES, \
            f"pickle emits {mod}.{name}, which the tables do not name"


@pytest.mark.parametrize("module,name,proto,kind", [
    ("collections", "OrderedDict", 4, "safe"),
    ("torch._utils", "_rebuild_tensor_v2", 2, "safe"),
    ("torch", "BFloat16Storage", 2, "safe"),
    ("torch", "float32", 2, "safe"),
    ("copy_reg", "_reconstructor", 2, "safe"),            # protocol 2 compat mapping
    ("__builtin__", "set", 2, "safe"),
    ("torch", "load", 4, "dangerous"),
    ("torch.serialization", "pickle.loads", 4, "dangerous"),
    ("torch.storage", "_load_from_bytes", 4, "dangerous"),
    ("collections", "OrderedDict.__init__.__globals__", 4, "dangerous"),
    ("numpy", "load", 4, "dangerous"),
    ("posix", "system", 4, "dangerous"),
    ("nt", "system", 4, "dangerous"),
    ("subprocess", "anything", 4, "dangerous"),
    ("operator", "methodcaller", 4, "dangerous"),
    ("types", "CodeType", 4, "dangerous"),
    ("_sys", "modules", 4, "dangerous"),
    ("__main__", "Net", 4, "unknown"),
    ("sklearn.linear_model", "LogisticRegression", 4, "unknown"),
    ("torch", "interpolate", 4, "unknown"),                # no prefix-allowlisting
    ("collections", "OrderedDict.fromkeys", 4, "unknown"),  # an allowlisted name, extended
])
def test_global_classification(module, name, proto, kind):
    assert MS.classify_global(module, name, proto)[0] == kind


# ═══════════════════════════════════════════════════════════════════════════════
#  3. Per format: benign and malicious
# ═══════════════════════════════════════════════════════════════════════════════
@pytest.mark.parametrize("name,data,expected", list(F.corpus()),
                         ids=[c[0] for c in F.corpus()])
def test_every_fixture_reads_as_expected(name, data, expected):
    fs = scan(data, name)
    assert fs.verdict == expected, (fs.verdict, [i.message for i in fs.issues], fs.gaps)


@pytest.mark.parametrize("make,evidence", [
    (F.memo_stack_global, "os.system"),
    (F.decoy_stack_global, "os.system"),
    (F.binstring_stack_global, "os.system"),
    (F.dotted_traversal, "numpy.testing._private.utils.os.system"),
    (F.compat_builtin_eval, "__builtin__.eval"),
    (F.protocol0_system, "os.system"),
    (F.inst_opcode, "os.system"),
])
def test_each_pickle_evasion_is_resolved_to_the_callable(make, evidence):
    fs = scan(make(), "m.pkl")
    assert any(i.rule == "OW-MDL-01" and i.evidence == evidence for i in fs.issues), \
        [(i.rule, i.evidence) for i in fs.issues]


def test_a_name_computed_at_load_time_is_high_not_clean():
    fs = scan(F.dynamic_stack_global(), "m.pkl")
    assert "OW-MDL-02" in rules(fs) and fs.verdict == "MALICIOUS"


def test_a_name_longer_than_the_reader_keeps_is_unresolved_not_safe():
    fs = scan(F.long_name_stack_global(), "m.pkl")
    assert "OW-MDL-02" in rules(fs)


def test_an_unknown_global_is_a_warn_never_clean():
    fs = scan(F.unknown_global(), "m.pkl")
    assert rules(fs) == {"OW-MDL-03"} and fs.verdict == "SUSPICIOUS"


def test_a_second_pickle_after_the_first_is_read():
    fs = scan(F.hidden_second_pickle(), "m.pkl")
    assert fs.pickles == 2 and "OW-MDL-01" in rules(fs)


def test_trailing_bytes_that_are_not_a_pickle_are_a_gap():
    fs = scan(F.benign_data() + b"\x00\x01garbage", "m.pkl")
    assert fs.verdict == "INERT" and not fs.complete
    assert any("not a pickle stream and were not examined" in g for g in fs.gaps)


def test_the_torch_legacy_tail_is_storage_not_a_gap():
    fs = scan(F.torch_legacy(F.torch_data_pkl()), "m.pt")
    assert fs.complete and fs.pickles == 5 and fs.format == "pytorch-legacy"


def test_a_joblib_stream_states_what_it_could_not_follow():
    data = (F.PROTO4 + F.glob("joblib.numpy_pickle", "NumpyArrayWrapper")
            + F.asm("EMPTY_TUPLE", "REDUCE", "EMPTY_DICT", "BUILD") + b"\xff\xfe\x00raw")
    fs = scan(data, "m.joblib")
    assert not fs.complete and any("joblib" in g for g in fs.gaps)


def test_a_pickle_nested_in_bytes_is_found():
    fs = scan(F.nested_in_bytes(), "m.pkl")
    assert any(i.rule == "OW-MDL-01" and "nested" in i.message for i in fs.issues)


def test_a_nested_protocol0_string_pickle_is_found():
    inner = F.protocol0_system().decode("latin-1").encode("unicode_escape").decode("ascii")
    data = b"S'" + inner.replace("'", "\\'").encode("ascii") + b"'\n."
    fs = scan(data, "m.pkl")
    assert "OW-MDL-01" in rules(fs)


def test_an_ambiguous_suffix_that_is_not_a_pickle_is_a_note_not_a_gap():
    fs = scan(b"\x0a\x08sentencepiece-ish protobuf", "tokenizer.model")
    assert fs.complete and fs.verdict == "UNKNOWN" and not fs.issues


def test_a_pickle_suffix_that_does_not_parse_is_a_gap():
    fs = scan(b"\x0a\x08not a pickle", "weights.pkl")
    assert not fs.complete and fs.verdict == "UNKNOWN"


def test_bytes_win_over_the_name():
    fs = scan(F.evil_system(), "weights.safetensors")
    assert fs.format == "pickle" and fs.verdict == "MALICIOUS"


# ── PyTorch ─────────────────────────────────────────────────────────────────
def test_every_pickle_member_is_scanned_including_duplicates():
    """zipfile.open(name) returns the LAST member of a name and a loader may read the
    first: both are scanned."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z, pytest.warns(UserWarning):
        z.writestr("archive/data.pkl", F.torch_data_pkl())
        z.writestr("archive/data.pkl", F.evil_system(2))
    fs = scan(buf.getvalue(), "m.pt")
    assert "OW-MDL-01" in rules(fs)


def test_torchscript_constants_are_scanned_and_code_is_a_gap():
    data = F.torch_zip(F.torch_data_pkl(), extra=[
        ("archive/constants.pkl", F.evil_open(2)),
        ("archive/code/__torch__/m.py", b"def forward(self, x):\n  return x\n")])
    fs = scan(data, "m.pt")
    assert "OW-MDL-01" in rules(fs)
    assert any("TorchScript" in g for g in fs.gaps)


def test_a_ranged_prefix_of_a_big_checkpoint_is_walked_by_local_headers():
    """MART-04 reads the first 8 MiB. A real checkpoint's central directory is at the
    END, so the prefix is walked from local headers: data.pkl comes first."""
    data = F.big_torch_zip(malicious=True)
    prefix = data[:8 * 1024 * 1024]
    fs = scan(prefix, "model.pt", total_size=len(data))
    assert "OW-MDL-01" in rules(fs) and not fs.complete
    benign = F.big_torch_zip(malicious=False)
    fs = scan(benign[:8 * 1024 * 1024], "model.pt", total_size=len(benign))
    assert fs.verdict == "EXECUTABLE" and not fs.complete
    fs = scan(benign[:8 * 1024 * 1024], "model.pt", total_size=MS.UNKNOWN_SIZE)
    assert not fs.complete


# ── safetensors ─────────────────────────────────────────────────────────────
@pytest.mark.parametrize("label,data", [
    ("hole", F.safetensors({"a": ("F32", [2], (0, 8)), "b": ("F32", [2], (12, 20))})),
    ("trailing", F.safetensors(trailing=b"\x80\x04hidden-pickle")),
    ("size", F.safetensors({"a": ("F32", [4], (0, 8))})),
    ("dtype", F.safetensors({"a": ("F99", [2], (0, 8))})),
    ("shape", F.safetensors(header='{"a": {"dtype": "F32", "shape": [2, -1], '
                                   '"data_offsets": [0, 8]}}')),
    ("offsets", F.safetensors(header='{"a": {"dtype": "F32", "shape": [2], '
                                     '"data_offsets": [8, 0]}}')),
    ("past-end", F.safetensors({"a": ("F32", [4], (0, 16))}, data=b"\x00" * 8)),
    ("dup", F.safetensors(header='{"a": {"dtype": "U8", "shape": [1], "data_offsets": [0, 1]},'
                                 ' "a": {"dtype": "U8", "shape": [1], "data_offsets": [0, 1]}}',
                          data=b"\x00")),
    ("meta", F.safetensors(metadata={"k": 1})),
    ("brace", F.safetensors(header=' {"a": {"dtype": "U8", "shape": [1], "data_offsets": [0, 1]}}',
                            data=b"\x00")),
    ("utf8", F.safetensors(header=b'{"\xff": 1}')),
    ("json", F.safetensors(header="{not json")),
    ("header-past-end", F.safetensors(header_len=10 ** 6)),
    ("header-too-large", F.safetensors(header_len=200_000_000)),
])
def test_safetensors_inconsistencies_are_findings(label, data):
    fs = scan(data, "m.safetensors")
    assert "OW-MDL-12" in rules(fs), (label, fs.issues, fs.gaps)
    assert fs.format == "safetensors" and fs.executes is False


def test_safetensors_metadata_is_never_echoed():
    secret = "IGNORE PREVIOUS INSTRUCTIONS \x1b[31m" + "x" * 50
    fs = scan(F.safetensors(metadata={"note": secret}), "m.safetensors")
    blob = json.dumps(fs.summary())
    assert "IGNORE PREVIOUS" not in blob and "\x1b" not in blob
    assert fs.verdict == "INERT" and fs.complete


def test_safetensors_with_an_unknown_total_size_is_not_complete():
    data = F.safetensors()
    fs = scan(data, "m.safetensors", total_size=MS.UNKNOWN_SIZE)
    assert not fs.complete and any("total size is unknown" in g for g in fs.gaps)


# ── GGUF ────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("template", [F.CHATML, F.LLAMA3, F.TOOLS_TEMPLATE])
def test_real_chat_templates_raise_nothing(template):
    fs = scan(F.gguf([("tokenizer.chat_template", "str", template)]), "m.gguf")
    assert not fs.issues and fs.complete


@pytest.mark.parametrize("template", [
    F.SSTI_TEMPLATE, F.ATTR_TEMPLATE,
    "{{ cycler.__init__.__globals__.os.popen('id').read() }}",
    "{% for c in [].__class__.__base__.__subclasses__() %}{% endfor %}",
    "{{ self._TemplateReference__context }}",
    "{{ ('_' ~ '_class_' ~ '_') }}",
    "{% import 'os' as os %}",
    "{{ joiner.__init__ }}",
])
def test_template_injection_constructs_are_found(template):
    fs = scan(F.gguf([("tokenizer.chat_template", "str", template)]), "m.gguf")
    assert "OW-MDL-13" in rules(fs) and fs.verdict == "MALICIOUS"


def test_named_chat_templates_are_checked_too():
    fs = scan(F.gguf([("tokenizer.chat_template.tool_use", "str", F.SSTI_TEMPLATE)]), "m.gguf")
    assert "OW-MDL-13" in rules(fs)


def test_template_text_outside_jinja_blocks_is_prompt_text():
    fs = scan(F.gguf([("tokenizer.chat_template", "str",
                       "You may discuss __class__ and os.popen. {{ messages[0]['content'] }}")]),
              "m.gguf")
    assert not fs.issues


def test_a_big_endian_gguf_is_parsed():
    fs = scan(F.gguf([("tokenizer.chat_template", "str", F.SSTI_TEMPLATE)], e=">"), "m.gguf")
    assert "OW-MDL-13" in rules(fs)


@pytest.mark.parametrize("label,data", [
    ("kv-count", F.gguf(kv_count=1 << 60)),
    ("tensor-count", F.gguf(tensor_count=1 << 60)),
    ("string-past-end", F.gguf([("general.name", struct.pack("<IQ", 8, 1 << 40), None)])),
    ("key-too-long", b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + struct.pack("<Q", 70000)
     + b"k" * 70000 + struct.pack("<I", 4) + b"\x00" * 300),
    ("array-count", F.gguf([("a", struct.pack("<IIQ", 9, 8, 1 << 50), None)])),
    ("bad-vtype", F.gguf([("a", struct.pack("<I", 99), None)])),
    ("ndims", F.gguf(tensors=[("t", [1, 1, 1, 1, 1], 0, 0)])),
    ("type-id", F.gguf(tensors=[("t", [4], 200, 0)])),
    ("alignment", F.gguf([("general.alignment", "u32", 7)])),
    ("bool", F.gguf([("general.flag", "bool", 2)])),
    ("version", F.gguf(version=99)),
    ("offset", F.gguf(tensors=[("t", [4], 0, 1 << 50)])),
    ("name", F.gguf(tensors=[("n" * 100, [4], 0, 0)])),
], ids=_short_id)
def test_gguf_malformed_headers_are_findings(label, data):
    fs = scan(data, "m.gguf")
    assert "OW-MDL-14" in rules(fs), (label, fs.issues, fs.gaps)


def test_gguf_absurd_shape():
    fs = scan(F.gguf(tensors=[("t", [1 << 30, 1 << 30, 1 << 4], 0, 0)]), "m.gguf")
    assert "OW-MDL-11" in rules(fs)


def test_gguf_v1_is_a_stated_gap():
    fs = scan(b"GGUF" + struct.pack("<I", 1) + b"\x00" * 64, "m.gguf")
    assert not fs.complete and any("version 1" in g for g in fs.gaps)


def test_an_oversized_template_is_checked_in_part_and_says_so():
    lim = MS.Limits(max_string=1024)
    tmpl = "{{ messages }}" * 200 + "{{ ().__class__ }}"
    fs = MS.scan_bytes(F.gguf([("tokenizer.chat_template", "str", tmpl)]), "m.gguf",
                       limits=lim)
    assert not fs.complete


# ── ONNX ────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("loc", ["../../../etc/passwd", "/etc/passwd", "C:\\Windows\\win.ini",
                                 "file:///etc/shadow", "~/.aws/credentials",
                                 "weights/../../x.bin", "a\\..\\..\\b"])
def test_onnx_external_data_that_escapes_is_high(loc):
    fs = scan(F.onnx_external(loc), "m.onnx")
    assert "OW-MDL-09" in rules(fs)


@pytest.mark.parametrize("loc", ["weights.bin", "data/w.bin"])
def test_onnx_external_data_inside_the_directory_is_fine(loc):
    assert not scan(F.onnx_external(loc), "m.onnx").issues


def test_onnx_custom_op_in_a_subgraph_is_found():
    fs = scan(F.onnx_subgraph_custom(), "m.onnx")
    assert "OW-MDL-10" in rules(fs)


def test_onnx_model_local_functions_and_runtime_builtins_are_not_custom_ops():
    assert not scan(F.onnx_local_function(), "m.onnx").issues
    assert not scan(F.onnx_ort_contrib(), "m.onnx").issues


def test_onnx_absurd_and_negative_shapes():
    fs = scan(F.onnx_absurd(), "m.onnx")
    msgs = " ".join(i.message for i in fs.issues if i.rule == "OW-MDL-11")
    assert "2**40" in msgs and "negative" in msgs


def test_onnx_packed_dims_are_read():
    model = F.onnx_model(F.onnx_graph([], [F.onnx_tensor("p", [-1, 2], packed=True)]))
    assert "OW-MDL-11" in rules(scan(model, "m.onnx"))


def test_onnx_wire_reader_agrees_with_googles_encoder():
    """The ONNX fixtures are hand-encoded. Where google.protobuf is installed, the same
    tensor is built by Google's own encoder (a dynamic descriptor carrying onnx.proto's
    field numbers) and must read the same way, packed and unpacked."""
    pytest.importorskip("google.protobuf")
    from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
    fdp = descriptor_pb2.FileDescriptorProto(name="mini_onnx.proto", package="mini",
                                             syntax="proto2")
    T = descriptor_pb2.FieldDescriptorProto
    ss = fdp.message_type.add(name="SS")
    ss.field.add(name="key", number=1, type=T.TYPE_STRING, label=T.LABEL_OPTIONAL)
    ss.field.add(name="value", number=2, type=T.TYPE_STRING, label=T.LABEL_OPTIONAL)
    t = fdp.message_type.add(name="Tensor")
    t.field.add(name="dims", number=1, type=T.TYPE_INT64, label=T.LABEL_REPEATED)
    t.field.add(name="name", number=8, type=T.TYPE_STRING, label=T.LABEL_OPTIONAL)
    t.field.add(name="external_data", number=13, type=T.TYPE_MESSAGE,
                label=T.LABEL_REPEATED, type_name=".mini.SS")
    t.field.add(name="data_location", number=14, type=T.TYPE_INT32, label=T.LABEL_OPTIONAL)
    g = fdp.message_type.add(name="Graph")
    g.field.add(name="initializer", number=5, type=T.TYPE_MESSAGE, label=T.LABEL_REPEATED,
                type_name=".mini.Tensor")
    m = fdp.message_type.add(name="Model")
    m.field.add(name="graph", number=7, type=T.TYPE_MESSAGE, label=T.LABEL_OPTIONAL,
                type_name=".mini.Graph")
    pool = descriptor_pool.DescriptorPool()
    pool.Add(fdp)
    Model = message_factory.GetMessageClass(pool.FindMessageTypeByName("mini.Model"))
    msg = Model()
    tensor = msg.graph.initializer.add(name="w", dims=[-3, 1 << 41], data_location=1)
    tensor.external_data.add(key="location", value="../../etc/passwd")
    fs = scan(msg.SerializeToString(), "m.onnx")
    assert {"OW-MDL-09", "OW-MDL-11"} <= rules(fs)


# ── TensorFlow ──────────────────────────────────────────────────────────────
def test_checkpoint_ops_are_not_flagged():
    assert not scan(F.tf_benign(), "saved_model.pb").issues


@pytest.mark.parametrize("make,rule", [
    (F.tf_readfile_in_function, "OW-MDL-07"), (F.tf_writefile_node, "OW-MDL-07"),
    (F.tf_pyfunc, "OW-MDL-08"), (F.tf_print_to_file, "OW-MDL-07"),
    (F.tf_op_list_only, "OW-MDL-07"),
])
def test_tf_ops_are_found(make, rule):
    assert rule in rules(scan(make(), "saved_model.pb"))


def test_tf_print_to_stderr_is_fine():
    assert not scan(F.tf_print_to_stderr(), "saved_model.pb").issues


def test_a_frozen_graph_is_read_and_a_random_pb_is_only_a_note():
    graph = F.tf_graph([F.tf_node("leak", "ReadFile")])
    assert "OW-MDL-07" in rules(scan(graph, "frozen.pb"))
    fs = scan(b"\xff\xff\xff\xff not protobuf", "other.pb")
    assert fs.complete and not fs.issues


def test_pbtxt_is_a_stated_gap():
    fs = scan(b'meta_graphs { graph_def { node { op: "ReadFile" } } }', "saved_model.pbtxt")
    assert not fs.complete


def test_a_truncated_savedmodel_is_a_gap():
    data = F.tf_readfile_in_function()
    fs = scan(data[:len(data) // 2], "saved_model.pb", total_size=len(data))
    assert not fs.complete


# ── Keras ───────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("layer,rule", [
    (F.LAMBDA3, "OW-MDL-04"), (F.CUSTOM, "OW-MDL-05"),
    (F.DANGEROUS_FN, "OW-MDL-06"), (F.GET_FILE, "OW-MDL-06"),
])
def test_keras_config_findings(layer, rule):
    fs = scan(F.keras_zip(F.keras_config([layer])), "m.keras")
    assert rule in rules(fs) and fs.complete


def test_keras2_lambda_and_tfoplambda_in_a_zip_config():
    fs = scan(F.keras_zip(F.keras2_lambda_config()), "m.keras")
    assert "OW-MDL-04" in rules(fs)
    fs = scan(F.keras_zip(F.keras2_tfop("io.write_file")), "m.keras")
    assert "OW-MDL-06" in rules(fs)
    assert not scan(F.keras_zip(F.keras2_tfop("math.add")), "m.keras").issues


def test_every_h5_is_not_evaluated_even_when_clean():
    fs = scan(F.fake_h5(F.keras_config([F.DENSE])), "m.h5")
    assert not fs.issues and not fs.complete and fs.verdict == "INERT"
    fs = scan(F.fake_h5(None), "data.h5")
    assert not fs.complete


def test_keras_metadata_pb_is_searched_for_layer_configs():
    fs = scan(F.keras_metadata_pb(F.keras2_lambda_config()), "keras_metadata.pb")
    assert "OW-MDL-04" in rules(fs)


def test_a_deeply_nested_keras_config_is_a_gap_not_a_crash():
    deep = "[" * 100000 + "]" * 100000
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("config.json", deep)
        z.writestr("metadata.json", "{}")
    fs = scan(buf.getvalue(), "m.keras")
    assert not fs.complete


# ── NumPy ───────────────────────────────────────────────────────────────────
def test_npz_object_member_is_scanned():
    fs = scan(F.npz([("a.npy", F.npy_float()), ("b.npy", F.npy_object_evil())]), "m.npz")
    assert "OW-MDL-01" in rules(fs)


# ── archives ────────────────────────────────────────────────────────────────
def test_zip_and_tar_traversal_and_links():
    assert "OW-MDL-15" in rules(scan(F.zip_traversal(), "m.pt"))
    tg = F.tar_gz([("../../etc/x", b"x"), ("ok.txt", b"y")], links=[("l", "/etc/passwd", True),
                                                                       ("h", "../../x", False)])
    fs = scan(tg, "model.tar.gz")
    assert sum(1 for i in fs.issues if i.rule == "OW-MDL-15") == 3


def test_sagemaker_code_is_a_note():
    fs = scan(F.sagemaker_tar(F.torch_zip(F.torch_data_pkl())), "model.tar.gz")
    assert fs.complete and any("code" in n for n in fs.notes)


def test_a_corrupt_tar_header_is_a_gap():
    tg = bytearray(F.tar_gz([("model.pkl", F.benign_data())]))
    import gzip as _gz
    raw = bytearray(_gz.decompress(bytes(tg)))
    raw[150] ^= 0xff
    fs = scan(_gz.compress(bytes(raw)), "model.tar.gz")
    assert not fs.complete


def test_a_tar_member_cut_short_is_a_gap():
    import gzip as _gz
    raw = _gz.decompress(F.tar_gz([("model.pkl", F.evil_system() * 50)]))
    fs = scan(_gz.compress(raw[:700]), "model.tar.gz")
    assert not fs.complete


def test_archives_nested_past_the_depth_bound_are_a_gap():
    data = F.evil_system()
    for _ in range(6):
        data = F.tar_gz([("inner.tar.gz", data)])
    fs = scan(data, "model.tar.gz")
    assert not fs.complete


# ═══════════════════════════════════════════════════════════════════════════════
#  4. Bounds: every one a stated gap, nothing allocated by a declared length
# ═══════════════════════════════════════════════════════════════════════════════
def test_zip_bomb_is_found_and_not_inflated():
    fs = scan(F.zip_bomb(), "m.pt")
    assert "OW-MDL-16" in rules(fs) and not fs.complete


def test_gzip_bomb_is_found_and_stopped():
    fs = scan(F.gzip_bomb(), "m.pkl.gz")
    assert "OW-MDL-16" in rules(fs) and not fs.complete


@pytest.mark.parametrize("limits,data,name", [
    (MS.Limits(max_ops=10), F.benign_ordered(), "m.pkl"),
    (MS.Limits(max_string=4), F.protocol0_system(), "m.pkl"),
    (MS.Limits(max_members=2), F.torch_zip(F.torch_data_pkl()), "m.pt"),
    (MS.Limits(max_inflate=16), F.keras_zip(F.keras_config([F.DENSE])), "m.keras"),
    (MS.Limits(max_read=64), F.torch_zip(F.torch_data_pkl()), "m.pt"),
    (MS.Limits(max_entries=3), F.onnx_benign(), "m.onnx"),
    (MS.Limits(max_header=16), F.safetensors(), "m.safetensors"),
    (MS.Limits(max_member=8), F.tar_gz([("m.pkl", F.benign_data())]), "m.tar.gz"),
    (MS.Limits(max_depth=1), F.sagemaker_tar(F.torch_zip(F.torch_data_pkl())), "m.tar.gz"),
], ids=["max_ops", "max_string", "max_members", "max_inflate", "max_read", "max_entries",
        "max_header", "max_member", "max_depth"])
def test_every_bound_is_a_stated_gap(limits, data, name):
    fs = MS.scan_bytes(data, name, limits=limits)
    assert not fs.complete, (name, fs.verdict, fs.gaps)


def test_the_stack_bound_holds():
    data = F.PROTO4 + b"(" * 200000 + b"N."
    fs = MS.scan_bytes(data, "m.pkl", limits=MS.Limits(max_stack=1000))
    assert not fs.complete and any("stack" in g for g in fs.gaps)


@pytest.mark.parametrize("label,data,name", [
    ("binbytes8", F.huge_binbytes8(), "m.pkl"),
    ("binunicode8", F.PROTO4 + F.asm("BINUNICODE8", struct.pack("<Q", 1 << 40)) + b"x" * 8,
     "m.pkl"),
    ("long4", F.PROTO4 + F.asm("LONG4", struct.pack("<i", 2 ** 31 - 1)) + b"x", "m.pkl"),
    ("gguf-string", F.gguf([("general.name", struct.pack("<IQ", 8, 1 << 40), None)]), "m.gguf"),
    ("gguf-array", F.gguf([("a", struct.pack("<IIQ", 9, 10, 1 << 40), None)]), "m.gguf"),
    ("safetensors", F.safetensors(header_len=1 << 40), "m.safetensors"),
    ("protobuf", F.varint((7 << 3) | 2) + F.varint(1 << 40) + b"\x00" * 8, "m.onnx"),
    ("npy", b"\x93NUMPY\x02\x00" + struct.pack("<I", 1 << 31) + b"{}", "m.npy"),
    ("tar", None, "m.tar"),
])
def test_no_reader_allocates_by_a_declared_length(label, data, name):
    """Each declares ~a terabyte. Peak memory must stay small and the scan quick."""
    if data is None:
        data = _tar_header_declaring(1 << 40) + b"\x80\x04" * 100
    tracemalloc.start()
    t0 = time.monotonic()
    try:
        fs = MS.scan_bytes(data, name)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 32 * 1024 * 1024, f"{label}: peak {peak} bytes"
    assert time.monotonic() - t0 < 5
    assert fs.issues or not fs.complete, label


def _tar_header_declaring(size: int) -> bytes:
    """A ustar header whose base-256 size field declares ``size`` bytes."""
    h = bytearray(512)
    h[0:5] = b"m.pkl"
    h[100:108] = b"0000644\x00"
    h[124] = 0x80
    h[125:136] = size.to_bytes(11, "big")
    h[156:157] = b"0"
    h[257:265] = b"ustar\x0000"
    h[148:156] = b" " * 8
    h[148:156] = b"%06o\x00 " % sum(h)
    return bytes(h)


def test_a_failed_scan_is_never_clean_whatever_raised():
    """Every exception path ends as a gap."""
    class Boom(MS.Blob):
        def read(self, off, n):
            raise RuntimeError("disk on fire")
    fs = MS.FileScan("x")
    MS._scan_top(Boom(MS.Budget(), avail=10, size=10), "m.pkl", fs)
    assert not fs.complete and fs.verdict == "UNKNOWN"


# ═══════════════════════════════════════════════════════════════════════════════
#  5. Output: messages, SARIF, the CLI
# ═══════════════════════════════════════════════════════════════════════════════
def test_attacker_text_is_escaped_and_cut_with_a_declared_length():
    assert MS.clean_text("a\nb\x1b[31m\u202e") == "a\\x0ab\\x1b[31m\\u202e"
    cut = MS.clean_text("x" * 500, 10)
    assert cut.startswith("x" * 10) and "(+490 chars)" in cut


def _tree(tmp_path):
    for name, data, _ in F.corpus():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    (tmp_path / "README.md").write_text("not a model")
    return tmp_path


def test_sarif_states_findings_rules_and_incomplete_coverage(tmp_path):
    res = MS.scan_tree(str(_tree(tmp_path)))
    doc = MS.to_sarif(res)
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "overwatch-modelscan"
    assert run["invocations"][0]["executionSuccessful"] is False      # legacy.h5
    notes = " ".join(n["message"]["text"] for n in run["invocations"][0]
                     ["toolExecutionNotifications"])
    assert "NOT EVALUATED legacy.h5" in notes
    ids = {r["ruleId"] for r in run["results"]}
    assert {"OW-MDL-01", "OW-MDL-04", "OW-MDL-07", "OW-MDL-09", "OW-MDL-13",
            "OW-MDL-17"} <= ids
    for r in run["tool"]["driver"]["rules"]:
        assert any(t.startswith("external/cwe/cwe-") for t in r["properties"]["tags"])
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in run["results"]}
    assert "evil/saved_model.pb" in uris and "README.md" not in uris


def test_sarif_lands_in_the_hubs_sast_lane():
    from engine import aws_ingest
    doc = MS.to_sarif(MS.TreeResult(files=[scan(F.evil_system(), "m.pkl")]))
    parsed = aws_ingest.parse_document(doc)
    assert parsed.lane == "sast" and parsed.sast[0].cwe == "CWE-502"
    gap = MS.to_sarif(MS.TreeResult(files=[scan(F.fake_h5(None), "m.h5")]))
    p = aws_ingest.parse_document(gap)
    assert p.lane == "sast" and p.coverage_gaps


def test_cli_exit_codes(tmp_path, capsys):
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "m.safetensors").write_bytes(F.safetensors())
    assert MS.main([str(clean)]) == 0
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "m.pkl").write_bytes(F.evil_system())
    out = tmp_path / "o.sarif"
    js = tmp_path / "o.json"
    assert MS.main([str(bad), "--sarif", str(out), "--json", str(js)]) == 1
    assert json.loads(out.read_text())["runs"][0]["results"]
    assert json.loads(js.read_text())["files"][0]["verdict"] == "MALICIOUS"
    gap = tmp_path / "gap"
    gap.mkdir()
    (gap / "m.h5").write_bytes(F.fake_h5(None))
    assert MS.main([str(gap)]) == 2
    exe = tmp_path / "exe"
    exe.mkdir()
    (exe / "m.pt").write_bytes(F.torch_zip(F.torch_data_pkl()))
    assert MS.main([str(exe)]) == 0
    assert MS.main([str(exe), "--fail-on", "LOW"]) == 1
    assert MS.main([str(tmp_path / "missing")]) == 2
    capsys.readouterr()


def test_the_walk_skips_links_and_states_lfs_pointers_and_budgets(tmp_path):
    (tmp_path / "real.pkl").write_bytes(F.benign_data())
    lfs = b"version " + b"https" + b"://git-lfs.example/spec/v1\noid sha256:00\nsize 9\n"
    (tmp_path / "lfs.safetensors").write_bytes(lfs)
    try:
        os.symlink("/etc/passwd", tmp_path / "link.pkl")
    except (OSError, NotImplementedError):
        pass
    res = MS.scan_tree(str(tmp_path))
    names = {f.name for f in res.files}
    assert "link.pkl" not in names
    lfs_scan = next(f for f in res.files if f.name == "lfs.safetensors")
    assert not lfs_scan.complete and "LFS" in lfs_scan.gaps[0]
    small = MS.scan_tree(str(tmp_path), MS.Limits(max_files=1))
    assert small.gaps and not small.complete


def test_the_cli_runs_by_path_in_isolated_mode(tmp_path):
    """The overwatch-scan image runs this file by path with ``python3 -I``: no engine
    package on the path, no current directory either."""
    import subprocess
    (tmp_path / "m.pkl").write_bytes(F.evil_system())
    out = tmp_path / "o.sarif"
    cp = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "engine", "cnapp_modelscan.py"),
                         str(tmp_path), "--sarif", str(out)], cwd=str(tmp_path),
                        capture_output=True, timeout=120, check=False)
    assert cp.returncode == 1, cp.stderr
    assert json.loads(out.read_text())["runs"][0]["results"][0]["ruleId"] == "OW-MDL-01"
    assert not os.path.exists(tmp_path / F.MARKER)


def test_every_rule_is_complete():
    for rid, r in MS.RULES.items():
        assert r["severity"] in MS.SEVERITIES and r["cwe"].startswith("CWE-")
        assert len(r["help"]) > 80 and r["fix"], rid


# ═══════════════════════════════════════════════════════════════════════════════
#  6. Adversarial review regressions (each was a way to read clean, or cleaner)
# ═══════════════════════════════════════════════════════════════════════════════
def test_r1_padding_findings_cannot_push_a_critical_out():
    """Found in review: issues past the per-file cap were dropped BEFORE the verdict was
    computed, so 200 unknown globals followed by os.system read SUSPICIOUS."""
    pad = b"".join(F.sbu(f"pad{i}") + F.sbu("X") + F.asm("STACK_GLOBAL", "POP")
                   for i in range(300))
    data = F.PROTO4 + pad + F.sbu("os") + F.sbu("system") + F.asm("STACK_GLOBAL") \
        + F.call_with_str("id") + F.asm("STOP")
    fs = scan(data, "m.pkl")
    assert fs.verdict == "MALICIOUS" and fs.issues_total == 301
    assert any(i.rule == "OW-MDL-01" for i in fs.issues)
    assert len(fs.issues) == MS.DEFAULT_LIMITS.max_issues
    sarif = MS.to_sarif(MS.TreeResult(files=[fs]))
    assert any("301 findings" in n["message"]["text"]
               for n in sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"])


@pytest.mark.parametrize("module,name", [
    ("pathlib", "Path.write_text"), ("pathlib", "PosixPath.write_bytes"),
    ("idlelib.pyshell", "ModifiedInterpreter.runcode"), ("lib2to3.pgen2.pgen",
                                                        "ParserGenerator.make_label"),
    ("logging.config", "dictConfig"), ("uuid", "_get_command_stdout"),
    ("pip", "main"), ("doctest", "debug_script"), ("unittest.mock", "_importer"),
])
def test_r2_published_gadgets_are_dangerous(module, name):
    assert MS.classify_global(module, name, 4)[0] == "dangerous"


@pytest.mark.parametrize("module,name", [("pathlib", "PosixPath"), ("uuid", "UUID"),
                                         ("logging", "getLogger")])
def test_r2_their_innocent_neighbours_are_not(module, name):
    assert MS.classify_global(module, name, 4)[0] == "unknown"


def test_r3_distinct_globals_are_counted_not_hoarded():
    many = b"".join(F.sbu(f"m{i}") + F.sbu("X") + F.asm("STACK_GLOBAL", "POP")
                    for i in range(12000))
    fs = scan(F.PROTO4 + many + F.asm("NONE", "STOP"), "m.pkl")
    s = fs.summary()
    assert s["globals_total"] == 12000 and len(s["globals"]) == 10000
    assert s["globals_truncated"] is True


def test_r4_junk_before_a_keras_zip_does_not_hide_it():
    """zipfile (which Keras uses) finds the end record and reads past leading bytes."""
    data = b"\x00junk" * 100 + F.keras_zip(F.keras_config([F.LAMBDA3]))
    fs = scan(data, "m.keras")
    assert "OW-MDL-04" in rules(fs)


def test_r5_a_zip_appended_to_a_pickle_is_scanned_too():
    data = F.benign_data() + F.torch_zip(F.torch_data_pkl(malicious=True))
    fs = scan(data, "m.pkl")
    assert "OW-MDL-01" in rules(fs)
    assert any("appended" in n for n in fs.notes)


def test_r5_stray_end_record_bytes_are_not_a_zip():
    data = F.safetensors(data=b"\x00" * 16 + b"PK\x05\x06" + b"\x00" * 4,
                         tensors={"a": ("U8", [24], (0, 24))})
    fs = scan(data, "m.safetensors")
    assert fs.complete and fs.verdict == "INERT"


@pytest.mark.parametrize("name,data", [
    ("m.npy", b"not numpy at all"), ("m.gguf", b"GGXX" + b"\x00" * 40),
    ("m.h5", b"plain text"), ("m.joblib", b"\x0a\x0bnot a joblib"),
])
def test_r6_a_name_that_claims_a_format_the_bytes_do_not_match_is_a_gap(name, data):
    fs = scan(data, name)
    assert not fs.complete, (name, fs.gaps, fs.notes)


def test_r7_a_tar_member_is_scanned_by_content_whatever_its_name():
    """Extraction then loading by whatever name the serving code uses (or a hard link
    giving a model's name to another member's bytes)."""
    tg = F.tar_gz([("weights.dat", F.evil_system()), ("data.txt", b"plain text")],
                  links=[("model.pth", "weights.dat", False)])
    fs = scan(tg, "model.tar.gz")
    assert "OW-MDL-01" in rules(fs) and fs.complete


def test_r7_random_member_bytes_that_only_look_like_a_pickle_are_not_a_gap():
    tg = F.tar_gz([("blob.raw", b"\x80\x02\x00\x01 random tensor bytes" * 10)])
    fs = scan(tg, "model.tar.gz")
    assert fs.complete and not fs.issues


@pytest.mark.parametrize("name,codec", [("m.joblib", "zlib"), ("m.pkl.bz2", "bz2"),
                                        ("m.pkl.xz", "xz"), ("m.pkl.gz", "gzip")])
def test_r8_compressed_pickles_are_decompressed_and_scanned(name, codec):
    import bz2
    import gzip
    import lzma
    import zlib
    enc = {"zlib": zlib.compress, "bz2": bz2.compress, "xz": lambda b: lzma.compress(b),
           "gzip": gzip.compress}[codec]
    fs = scan(enc(F.evil_system()), name)
    assert "OW-MDL-01" in rules(fs) and fs.complete, (fs.format, fs.gaps)


def test_r8_compressed_bombs_are_caught_for_every_codec():
    import bz2
    import lzma
    for name, data in (("m.pkl.bz2", bz2.compress(b"\x00" * (40 << 20))),
                       ("m.pkl.xz", lzma.compress(b"\x00" * (40 << 20)))):
        fs = scan(data, name)
        assert "OW-MDL-16" in rules(fs) and not fs.complete, name


def test_r8_lz4_is_a_stated_gap():
    fs = scan(b"\x04\x22\x4d\x18" + b"\x00" * 64, "m.joblib")
    assert not fs.complete and any("lz4" in g for g in fs.gaps)


def test_r9_a_fifo_is_never_opened(tmp_path):
    p = tmp_path / "trap.pkl"
    OSC.mkfifo(p)
    res = MS.scan_tree(str(tmp_path))
    (fs,) = res.files
    assert not fs.complete and "regular file" in fs.gaps[0]


def test_r10_an_unreadable_root_is_a_gap_not_an_empty_clean_tree(tmp_path):
    res = MS.scan_tree(str(tmp_path / "gone"))
    assert not res.complete and res.gaps


@pytest.mark.parametrize("template", [
    "{{ ()['_'+'_class_'+'_'] }}", "{{ ()[('_'*2)+'class'+('_'*2)] }}",
    "{{ ('%c%cclass%c%c'|format(95,95,95,95)) }}",
])
def test_r11_assembled_dunders_are_found(template):
    fs = scan(F.gguf([("tokenizer.chat_template", "str", template)]), "m.gguf")
    assert "OW-MDL-13" in rules(fs)


def test_r12_more_tensorflow_file_ops():
    for op in ("DatasetToTFRecord", "FileSystemSetConfiguration", "GcsConfigureCredentials"):
        assert "OW-MDL-07" in rules(scan(F.tf_savedmodel(F.tf_graph([F.tf_node("n", op)])),
                                         "saved_model.pb")), op


def test_r13_attacker_member_names_are_escaped_everywhere():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("archive/\x1b[2Jevil\n.pkl", F.benign_data() + b"\xff")
        z.writestr("archive/data.pkl", F.torch_data_pkl())
    fs = scan(buf.getvalue(), "m.pt")
    text = json.dumps(fs.summary())
    assert "\u001b" not in text and "\x1b" not in "".join(fs.gaps + fs.notes)
    assert not fs.complete


def test_r14_the_legacy_api_never_calls_a_resolved_payload_unknown():
    from engine import aws_modelartifact as MA
    data = F.PROTO4 + F.sbu("os") + F.sbu("system") + F.asm("STACK_GLOBAL") + b"\xff"
    s = MA.scan_opcodes(data)
    assert s["parsed"] is False and s["dangerous_globals"] == ["os.system"]
    assert MA.verdict_for(s) == "MALICIOUS"


def test_r15_overlapping_zip_entries_are_a_bomb_finding_whichever_way_zipfile_reports_them():
    """Python 3.12's zipfile WARNS about overlapping entries and reads on; other versions
    raise. Found by fuzzing: the exception branch alone never fired."""
    data = bytearray(F.torch_zip(F.torch_data_pkl(malicious=True)))
    cd = data.index(b"PK\x01\x02")                   # archive/data.pkl's directory entry
    csize = struct.unpack_from("<I", data, cd + 20)[0]
    struct.pack_into("<I", data, cd + 20, csize + 64)
    fs = scan(bytes(data), "m.pt")
    assert "OW-MDL-16" in rules(fs) and not fs.complete, (fs.issues, fs.gaps)


def _overlap_names(data: bytes):
    zf = zipfile.ZipFile(io.BytesIO(data))
    infos = zf.infolist()
    hit = MS._zip_overlapping(infos, zf.start_dir)
    return {i.filename for i in infos if id(i) in hit}


def test_r15_the_overlap_is_found_from_the_directory_whatever_the_interpreter():
    """zipfile reports overlapping entries only from 3.12.2 / 3.11.8 / 3.10.14
    (CVE-2024-0450). On 3.12.1 the archive above scanned complete with no OW-MDL-16: a
    false clean set by the host's patch level. The scanner now reads the overlap off the
    central directory itself; this holds on an interpreter whose zipfile would also have
    caught it, so the check is exercised everywhere."""
    data = bytearray(F.torch_zip(F.torch_data_pkl(malicious=True)))
    assert _overlap_names(bytes(data)) == set()
    cd = data.index(b"PK\x01\x02")
    csize = struct.unpack_from("<I", data, cd + 20)[0]
    struct.pack_into("<I", data, cd + 20, csize + 64)
    assert _overlap_names(bytes(data)) == {"archive/data.pkl"}


def test_r15_an_ordinary_archive_with_extra_fields_is_never_an_overlap():
    """The check counts only the 30 fixed bytes and the name of each local header, so a
    member whose local header also carries extra fields (zip64, timestamps) cannot be
    pushed over the line by them."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(5):
            zi = zipfile.ZipInfo(f"m/{i}.bin")
            zi.extra = struct.pack("<HH", 0x5455, 5) + b"\x01" + struct.pack("<I", 0)
            z.writestr(zi, os.urandom(300) * (i + 1))
        z.writestr("m/empty.txt", b"")
    assert _overlap_names(buf.getvalue()) == set()
    fs = scan(buf.getvalue(), "a.zip")
    assert "OW-MDL-16" not in rules(fs)


def test_r15_the_warning_form_is_a_finding_and_the_member_is_still_read(monkeypatch):
    import warnings
    real_open = zipfile.ZipFile.open

    def warn_open(self, name, mode="r", *a, **k):
        if mode == "r":
            warnings.warn("Overlapped entries: 'archive/data.pkl' (possible zip bomb)")
        return real_open(self, name, mode, *a, **k)
    data = F.torch_zip(F.torch_data_pkl(malicious=True))
    monkeypatch.setattr(zipfile.ZipFile, "open", warn_open)
    fs = scan(data, "m.pt")
    assert {"OW-MDL-16", "OW-MDL-01"} <= rules(fs)


def test_r16_a_pickle_safetensors_polyglot_is_read_as_both():
    """The first eight bytes are a plausible header length AND a pickle opening; torch.load
    and pickle.load read the file as the pickle it also is."""
    data = (b"\x80\x02X" + struct.pack("<I", 2) + b"\x00{" + b"0"
            + b"cos\nsystem\n(S'id'\ntR.")
    n = struct.unpack("<Q", data[:8])[0]
    fs = scan(data, "m.safetensors", total_size=8 + n + 16)
    assert MS.sniff(data[:4096], "m.safetensors", 8 + n + 16) == "safetensors"
    assert "OW-MDL-01" in rules(fs) and fs.verdict == "MALICIOUS"


_FUZZ = [(n, d) for n, d, _ in F.corpus()] + [
    ("n.npz", F.npz([("a.npy", F.npy_object_evil())])), ("k.keras",
                                                         F.keras_zip(F.keras2_lambda_config())),
    ("km.pb", F.keras_metadata_pb(F.keras2_lambda_config())),
    ("sub.onnx", F.onnx_subgraph_custom()), ("be.gguf", F.gguf(e=">"))]


def test_r17_mutated_fixtures_never_raise_hang_or_hoard():
    """A deterministic slice of the mutation fuzz that found r15 (52,800 mutants, run by
    hand, found nothing else): flips, length fields set to boundary values, cuts, inserts
    and duplications. Every scan returns, quickly, small, and without an internal error;
    whatever it cannot read is a stated gap."""
    import random
    rng = random.Random(53)
    lim = MS.Limits(max_read=64 << 20, max_member=32 << 20, max_inflate=128 << 20)
    worst = 0.0
    for name, data in _FUZZ:
        for _ in range(25):
            b = bytearray(data)
            for _ in range(rng.randint(1, 6)):
                i = rng.randrange(max(1, len(b)))
                op = rng.random()
                if op < 0.4:
                    b[i:i + 1] = bytes([rng.randrange(256)])
                elif op < 0.6:
                    b[i:i + 8] = struct.pack("<Q", rng.choice([0, 2 ** 31, 2 ** 40, 2 ** 64 - 1]))
                elif op < 0.8:
                    del b[i:i + rng.randint(1, 64)]
                else:
                    b[i:i] = b[rng.randrange(max(1, len(b))):][:rng.randint(1, 128)]
            t0 = time.monotonic()
            fs = MS.scan_bytes(bytes(b), name, limits=lim)
            worst = max(worst, time.monotonic() - t0)
            assert not [g for g in fs.gaps if "scanner error" in g or g.startswith("stopped: ")], \
                (name, fs.gaps)
    assert worst < 2.0


def test_r18_an_appended_zip_is_read_even_when_the_first_reader_gives_up():
    data = F.gguf()[:60] + F.torch_zip(F.torch_data_pkl(malicious=True))
    fs = scan(data, "m.gguf")
    assert "OW-MDL-01" in rules(fs) and not fs.complete


def test_r18_a_members_failed_probe_does_not_rename_the_archive():
    fs = scan(F.tar_gz([("x.bin", b"\x0a not a pickle")]), "model.tar.gz")
    assert fs.format == "tar.gz"


# ═══════════════════════════════════════════════════════════════════════════════
#  The finishing pass: a model is what its bytes are, in the tree walk too
# ═══════════════════════════════════════════════════════════════════════════════
_P0_GLOBAL = b"cos\nsystem\n(S'id'\ntR."             # protocol 0, opens with GLOBAL
_P0_MARK = b"(S'id'\nios\nsystem\n."                 # protocol 0, opens with MARK (INST)


@pytest.mark.parametrize("name", ["m.pb", "m.onnx", "m.gguf", "m.keras", "m.h5", "m.pbtxt",
                                  "saved_model.pb", "m.txt", "m"])
def test_r19_a_protocol_0_pickle_is_a_pickle_whatever_its_name_claims(name):
    """``m.pb`` holding a protocol-0 pickle used to read UNKNOWN and COMPLETE: "some
    other protobuf", exit 0."""
    fs = scan(_P0_GLOBAL, name)
    assert fs.verdict == "MALICIOUS" and "OW-MDL-01" in rules(fs), (name, fs.summary())


@pytest.mark.parametrize("name", ["m.pb", "m.txt", "weights", "m.npz.txt"])
def test_r19_a_pickle_with_no_magic_is_found_in_bytes_no_format_claims(name):
    fs = scan(_P0_MARK, name)
    assert fs.verdict == "MALICIOUS" and "OW-MDL-01" in rules(fs), (name, fs.summary())


@pytest.mark.parametrize("data", [b".", b".gitignore\n*.pyc\n", b"copyright\n2024\nall rights",
                                  b"I am a readme\n", b"(not a pickle", b"\x0a\x03abc" * 4,
                                  b"N.", b"]."])
def test_r19_the_probe_does_not_turn_text_into_a_finding_or_a_gap(data):
    """Kept only when a loader would act on it: text that begins with an opcode letter,
    or a complete stream that resolves nothing, is neither a finding nor a gap."""
    fs = scan(data, "notes.txt")
    assert not fs.issues and fs.complete and fs.format != "pickle", fs.summary()
    pb = scan(data, "thing.pb")
    assert not pb.issues and pb.complete, pb.summary()


def test_r20_the_walk_finds_a_model_its_name_does_not_announce(tmp_path):
    """The walk selected by NAME only, so a tree whose one pickle was called ``weights``
    scanned zero files and was a complete, clean run."""
    import bz2
    import gzip
    import lzma
    import zlib
    evil = F.evil_system()
    files = {"weights": evil, "model.txt": _P0_GLOBAL, "a.sav": evil, "b.model": evil,
             "c.dat": evil, "m.pkl.gz": gzip.compress(evil), "m.joblib.z": zlib.compress(evil),
             "m.pt.bz2": bz2.compress(evil), "m.pkl.xz": lzma.compress(evil),
             "sub/blob": F.npy_object_evil(), "README.md": b"not a model",
             "data.gz": gzip.compress(b"just data"), "notes": b"c is a letter\n"}
    for rel, data in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    res = MS.scan_tree(str(tmp_path))
    by = {f.name: f for f in res.files}
    assert set(by) == set(files) - {"README.md", "data.gz", "notes"}
    for name, fs in by.items():
        assert fs.verdict == "MALICIOUS", (name, fs.summary())
    assert MS.exit_code(res, "CRITICAL") == 1


def test_r20_a_benign_tree_with_ordinary_files_is_still_complete(tmp_path):
    (tmp_path / "m.safetensors").write_bytes(F.safetensors())
    (tmp_path / "main.py").write_text("print('hi')\n")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
    (tmp_path / "empty").write_bytes(b"")
    res = MS.scan_tree(str(tmp_path))
    assert [f.name for f in res.files] == ["m.safetensors"]
    assert res.complete and MS.exit_code(res, "LOW") == 0


def test_r21_a_link_inside_the_tree_is_scanned_and_one_out_of_it_is_a_gap(tmp_path):
    """The Hugging Face cache layout: ``snapshots/<rev>/model.bin`` is a link to an
    extensionless blob. A link that leaves the tree is not followed, and is no longer
    only a note: the model a loader reaches through it was not evaluated."""
    tree = tmp_path / "tree"
    (tree / "blobs").mkdir(parents=True)
    (tree / "snap").mkdir()
    outside = tmp_path / "outside.pkl"
    outside.write_bytes(F.evil_system())
    (tree / "blobs" / "abc123").write_bytes(F.evil_system())
    OSC.symlink("../blobs/abc123", tree / "snap" / "pytorch_model.bin")
    res = MS.scan_tree(str(tree))
    by = {f.name: f for f in res.files}
    assert by["snap/pytorch_model.bin"].verdict == "MALICIOUS"
    assert res.complete

    OSC.symlink(str(outside), tree / "snap" / "out.pkl")
    OSC.symlink("nowhere", tree / "snap" / "dangling.pt")
    OSC.symlink(str(tmp_path), tree / "up")
    res = MS.scan_tree(str(tree))
    assert "snap/out.pkl" not in {f.name for f in res.files}
    assert not any(f.name.startswith("up/") for f in res.files)
    assert not res.complete and MS.exit_code(res, "LOW") != 0
    assert any("snap/out.pkl" in g for g in res.gaps)
    assert any("snap/dangling.pt" in g for g in res.gaps)
    assert any(n.startswith("up/") for n in res.notes)


def test_r21_a_sibling_directory_sharing_the_roots_prefix_is_outside(tmp_path):
    (tmp_path / "tree").mkdir()
    (tmp_path / "tree-other").mkdir()
    (tmp_path / "tree-other" / "x.pkl").write_bytes(F.evil_system())
    OSC.symlink(str(tmp_path / "tree-other" / "x.pkl"), tmp_path / "tree" / "x.pkl")
    res = MS.scan_tree(str(tmp_path / "tree"))
    assert not res.files and res.gaps


def test_r22_a_skipped_directory_is_stated(tmp_path, capsys):
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "x.pkl").write_bytes(F.evil_system())
    (tmp_path / "m.safetensors").write_bytes(F.safetensors())
    res = MS.scan_tree(str(tmp_path))
    assert any(n.startswith("vendor/") and "not walked" in n for n in res.notes)
    MS.main([str(tmp_path)])
    assert "vendor/" in capsys.readouterr().out


def test_r23_a_compressed_model_in_a_compression_not_decoded_is_a_gap(tmp_path):
    import lzma
    legacy = lzma.compress(F.evil_system(), format=lzma.FORMAT_ALONE)
    fs = scan(legacy, "m.pkl.lzma")
    assert not fs.complete and any("compress" in g for g in fs.gaps)
    (tmp_path / "m.pkl.lzma").write_bytes(legacy)
    res = MS.scan_tree(str(tmp_path))
    assert [f.name for f in res.files] == ["m.pkl.lzma"] and MS.exit_code(res) == 2


def _zip_declaring(entries_in_directory: int, declared: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for i in range(entries_in_directory):
            z.writestr(f"f{i}.pkl", b"")
    data = bytearray(buf.getvalue())
    at = data.rfind(b"PK\x05\x06")
    struct.pack_into("<HH", data, at + 8, declared, declared)
    return bytes(data)


def test_r24_a_zip_cannot_understate_its_own_member_count():
    """The member bound read the END RECORD's entry count, which ``zipfile`` ignores: it
    parses directory records until the declared size is used up. A directory of 300,000
    records declaring one was walked in full and was a complete scan."""
    lim = MS.Limits(max_members=50)
    lying = _zip_declaring(400, 1)
    fs = scan(lying, "m.zip", limits=lim)
    assert not fs.complete and fs.members == 0, fs.summary()
    assert any("member" in g and "bound" in g for g in fs.gaps)
    # ... and behind another format, where the zip is found from its end record.
    fs = scan(F.evil_system() + lying, "m.pkl", limits=lim)
    assert fs.verdict == "MALICIOUS" and fs.members == 0
    assert any("appended zip" in g and "bound" in g for g in fs.gaps), fs.gaps
    # An honest archive under the bound is still read.
    assert scan(_zip_declaring(40, 40), "m.zip", limits=lim).members == 40


def test_r24_the_directory_count_is_taken_before_zipfile_builds_it():
    """Counted from the records' own length fields, one past the bound and no further."""
    lim = MS.Limits(max_members=10_000)
    data = _zip_declaring(12_000, 3)
    blob = MS.Blob.of_bytes(data, MS.Budget(lim))
    why = MS._zip_refusal(blob, MS._zip_eocd(blob), lim)
    assert "10000-member bound" in why and "declares 3" in why
    assert blob.budget.read < 2 * 1024 * 1024


def test_r25_a_bound_reached_inside_a_nested_pickle_is_a_gap():
    """A nested candidate's parse failure is not a gap, but its findings are real. A
    candidate that ran out of opcode budget before its ``os.system`` was neither: INERT,
    complete, exit 0."""
    inner = b"\x80\x02" + b"N0" * 40_000 + b"cos\nsystem\n(S'id'\ntR."
    outer = pickle.dumps(inner, protocol=3)
    assert "OW-MDL-01" in rules(scan(outer, "m.pkl"))
    fs = scan(outer, "m.pkl", limits=MS.Limits(max_ops=50_000))
    assert not fs.complete, fs.summary()
    assert any("nested pickle" in g and "bound" in g for g in fs.gaps)
    # Data that merely fails to parse as a pickle is still not a gap.
    assert scan(pickle.dumps(b"\x80\x02N\xff\xff\xff", protocol=3), "m.pkl").complete


def test_r25_nested_candidates_are_kept_only_as_far_as_they_are_examined():
    many = pickle.dumps([b"\x80\x02N." + i.to_bytes(3, "big") for i in range(5000)], protocol=3)
    kept = []
    cur = MS._Cursor(MS.Blob.of_bytes(many, MS.Budget()))
    MS._run_pickle(cur, MS.FileScan(name="m"), "", cur.blob.budget, kept)
    assert len(kept) == MS._NESTED_MAX + 1
    fs = scan(many, "m.pkl")
    assert not fs.complete and any("nested pickle candidates beyond" in g for g in fs.gaps)


def test_r26_a_negative_pax_size_stops_the_tar_walk():
    def block(name, size, typ, body=b""):
        hdr = bytearray(512)
        hdr[0:len(name)] = name
        hdr[100:108] = b"0000644\x00"
        hdr[124:136] = b"%011o\x00" % size
        hdr[148:156] = b" " * 8
        hdr[156:157] = typ
        hdr[257:263] = b"ustar\x00"
        hdr[148:156] = b"%06o\x00 " % sum(hdr)
        return bytes(hdr) + body + b"\x00" * ((-len(body)) % 512)
    rec = b"13 size=-512\n"
    evil = F.evil_system()
    tar = (block(b"pax", len(rec), b"x", rec) + block(b"model.pkl", len(evil), b"0", evil)
           + b"\x00" * 1024)
    fs = scan(tar, "model.tar")
    assert not fs.complete and any("negative tar member size" in g for g in fs.gaps), fs.summary()


def test_r27_tree_gaps_are_bounded_and_an_unnamed_link_out_is_noted(tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    outside = tmp_path / "outside"
    outside.write_bytes(F.evil_system())
    for i in range(230):
        OSC.symlink(str(outside), tree / f"m{i:03}.pkl")
    OSC.symlink(str(outside), tree / "weights")
    res = MS.scan_tree(str(tree))
    assert not res.files and not res.complete
    assert len(res.gaps) == 201 and res.gaps[-1].startswith("30 more")
    assert any(n.startswith("weights:") and "not followed" in n for n in res.notes)
