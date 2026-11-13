"""Benign and malicious model files for every format ``engine/cnapp_modelscan`` reads.

Built at test time, in memory, so the repository carries no binary fixtures and every
sample is reproducible from this file. Run it as a script to write them to a directory
for inspection: ``python tests/_model_fixtures.py OUT_DIR``.

HOW EACH FORMAT IS PRODUCED, stated rather than implied:

* **pickle**: the stdlib ``pickle`` module WRITES the standard payloads (``__reduce__``
  returning ``os.system``, ``_io.open``, ``builtins.eval`` ...) in every protocol. The
  evasions (memo tricks, decoy strings, dotted traversal, EXT, nested pickles, a second
  pickle after the first) are assembled opcode by opcode with :func:`asm`. Nothing here
  ever unpickles: no ``pickle.load``/``loads`` and no ``Unpickler`` appear in this file.
* **PyTorch**: torch is not in the test image. The zip form is a hand-assembled replica of
  ``torch.save``'s layout (``archive/data.pkl`` naming ``torch._utils._rebuild_tensor_v2``
  and a ``torch.FloatStorage`` persistent id, ``archive/data/0``, ``archive/version``); the
  legacy raw form is its five pickles (magic number, protocol version, sys_info, object,
  storage keys) and storage bytes; the legacy tar form its four members.
* **safetensors, GGUF, .npy**: written from their specifications with ``struct`` and
  ``json`` (the formats are defined byte for byte, so this is how any writer produces them).
* **ONNX, TensorFlow SavedModel / GraphDef**: hand-encoded protobuf wire format using the
  field numbers of ``onnx/onnx.proto`` and ``tensorflow/core/{protobuf,framework}/*.proto``.
  Neither framework is in the test image. ``tests/test_modelscan.py`` cross-checks the
  wire reader against ``google.protobuf``'s own encoder where that package is installed.
* **Keras**: a ``.keras`` zip with the Keras 3 ``config.json`` / ``metadata.json`` shapes,
  the lambda marker read from ``keras/src/saving/serialization_lib.py``; the bytecode is
  ``marshal.dumps`` of a compiled lambda (compiled, never run). Legacy ``.h5`` is an HDF5
  signature followed by the model config as text: HDF5 itself is not produced (and is
  not parsed: the scanner states it as a gap).
"""
from __future__ import annotations

import base64
import builtins
import gzip
import io
import json
import marshal
import os
import pickle
import pickletools
import struct
import subprocess
import sys
import tarfile
import zipfile

#: The file a payload creates if anything ever unpickles it.
MARKER = "MODEL_PAYLOAD_RAN.txt"

_CODE = {op.name: op.code.encode("latin-1") for op in pickletools.opcodes}


# ── pickle ────────────────────────────────────────────────────────────────────
class Reduce:
    """``__reduce__`` returning (fn, args): what every pickle RCE payload is."""

    def __init__(self, fn, args=()):
        self.fn, self.args = fn, args

    def __reduce__(self):
        return (self.fn, self.args)


def evil_open(protocol=4) -> bytes:
    """Opens (creates) MARKER if unpickled. Pickles as ``_io.open``."""
    return pickle.dumps(Reduce(open, (MARKER, "w")), protocol=protocol)


def evil_system(protocol=4) -> bytes:
    return pickle.dumps(Reduce(os.system, ("touch " + MARKER,)), protocol=protocol)


def evil_eval(protocol=4) -> bytes:
    return pickle.dumps(Reduce(builtins.eval, ("1+1",)), protocol=protocol)


def evil_popen(protocol=4) -> bytes:
    return pickle.dumps(Reduce(subprocess.Popen, (["true"],)), protocol=protocol)


def benign_data(protocol=4) -> bytes:
    return pickle.dumps({"lr": 0.01, "layers": [1, 2, 3], "name": "model"}, protocol=protocol)


def benign_ordered(protocol=4) -> bytes:
    import collections
    return pickle.dumps(collections.OrderedDict([("w", [1.0, 2.0])]), protocol=protocol)


def asm(*parts) -> bytes:
    """Assemble opcodes: a str is an opcode NAME, bytes are raw argument bytes."""
    out = b""
    for p in parts:
        out += _CODE[p] if isinstance(p, str) else p
    return out


def sbu(s: str) -> bytes:
    b = s.encode("utf-8")
    return _CODE["SHORT_BINUNICODE"] + bytes([len(b)]) + b


def bu(s: str) -> bytes:
    b = s.encode("utf-8")
    return _CODE["BINUNICODE"] + struct.pack("<I", len(b)) + b


def glob(mod: str, name: str) -> bytes:
    return _CODE["GLOBAL"] + mod.encode() + b"\n" + name.encode() + b"\n"


def call_with_str(arg: str) -> bytes:
    """MARK <arg> TUPLE REDUCE: call the callable on the stack with one string."""
    return asm("MARK", sbu(arg), "TUPLE", "REDUCE")


PROTO4 = asm("PROTO", b"\x04")
PROTO2 = asm("PROTO", b"\x02")


def memo_stack_global() -> bytes:
    """'os' and 'system' memoized, popped, fetched back with BINGET: the two strings
    before STACK_GLOBAL are not the operands a naive tracker sees."""
    return (PROTO4 + sbu("os") + asm("MEMOIZE") + sbu("system") + asm("MEMOIZE", "POP", "POP")
            + asm("BINGET", b"\x00", "BINGET", b"\x01", "STACK_GLOBAL")
            + call_with_str("id") + asm("STOP"))


def decoy_stack_global() -> bytes:
    """'os', 'system', then a decoy string popped before STACK_GLOBAL."""
    return (PROTO4 + sbu("os") + sbu("system") + sbu("collections") + asm("POP")
            + asm("STACK_GLOBAL") + call_with_str("id") + asm("STOP"))


def binstring_stack_global() -> bytes:
    """Operands as protocol-1 SHORT_BINSTRINGs: CPython decodes them to str (encoding
    ASCII) and STACK_GLOBAL accepts them; a tracker of unicode opcodes only sees nothing."""
    return (PROTO4 + asm("SHORT_BINSTRING", b"\x02os", "SHORT_BINSTRING", b"\x06system",
                         "STACK_GLOBAL") + call_with_str("id") + asm("STOP"))


def dynamic_stack_global() -> bytes:
    """The module name is computed at load time (_codecs.encode('bf', 'rot13') == 'os')."""
    return (PROTO4 + glob("_codecs", "encode") + asm("MARK") + sbu("bf") + sbu("rot13")
            + asm("TUPLE", "REDUCE") + sbu("system") + asm("STACK_GLOBAL")
            + call_with_str("id") + asm("STOP"))


def long_name_stack_global() -> bytes:
    """A 'name' longer than the reader keeps: unresolvable, never assumed safe."""
    return (PROTO4 + sbu("collections") + bu("OrderedDict" + "." * 70000)
            + asm("STACK_GLOBAL", "EMPTY_TUPLE", "REDUCE", "STOP"))


def dotted_traversal() -> bytes:
    """Protocol 4 resolves dotted names attribute by attribute: an innocent module,
    then .os.system."""
    return (PROTO4 + sbu("numpy") + sbu("testing._private.utils.os.system")
            + asm("STACK_GLOBAL") + call_with_str("id") + asm("STOP"))


def compat_builtin_eval() -> bytes:
    """Protocol 2 names __builtin__.eval; find_class maps it to builtins.eval."""
    return PROTO2 + glob("__builtin__", "eval") + call_with_str("1+1") + asm("STOP")


def protocol0_system() -> bytes:
    return b"cos\nsystem\n(S'id'\ntR."


def ext_opcode() -> bytes:
    return PROTO2 + asm("EXT1", b"\x07", "EMPTY_TUPLE", "REDUCE", "STOP")


def inst_opcode() -> bytes:
    """INST names the class and instantiates it in one opcode (protocol 0)."""
    return b"(S'id'\nios\nsystem\n."


def unknown_global() -> bytes:
    return PROTO4 + sbu("mypkg.models") + sbu("Net") + asm(
        "STACK_GLOBAL", "EMPTY_TUPLE", "REDUCE", "STOP")


def hidden_second_pickle() -> bytes:
    """A benign pickle, then a malicious one: torch's legacy loader reads five in a row."""
    return benign_data() + evil_system()


def nested_in_bytes() -> bytes:
    """A pickle whose bytes payload is itself a malicious pickle (what a
    torch.storage._load_from_bytes-style gadget would unpickle)."""
    inner = evil_open()
    return PROTO4 + asm("BINBYTES", struct.pack("<I", len(inner))) + inner + asm("STOP")


def huge_binbytes8() -> bytes:
    """BINBYTES8 declaring 2**62 bytes: a reader that allocates by declared length dies."""
    return PROTO4 + asm("BINBYTES8", struct.pack("<Q", 1 << 62)) + b"x" * 16


def all_protocol_payloads():
    """(label, bytes) for the standard payloads in protocols 0-5."""
    for proto in range(0, 6):
        yield f"open-p{proto}", evil_open(proto)
        yield f"system-p{proto}", evil_system(proto)
        yield f"eval-p{proto}", evil_eval(proto)
        yield f"popen-p{proto}", evil_popen(proto)


# ── PyTorch ───────────────────────────────────────────────────────────────────
def torch_data_pkl(malicious: bool = False) -> bytes:
    """What torch.save writes as archive/data.pkl for {'weight': tensor(2x2)}, assembled."""
    tensor = (glob("torch._utils", "_rebuild_tensor_v2")
              + asm("MARK", "MARK") + sbu("storage") + glob("torch", "FloatStorage")
              + sbu("0") + sbu("cpu") + asm("BININT1", b"\x04", "TUPLE", "BINPERSID")
              + asm("BININT1", b"\x00")
              + asm("BININT1", b"\x02", "BININT1", b"\x02", "TUPLE2")
              + asm("BININT1", b"\x02", "BININT1", b"\x01", "TUPLE2", "NEWFALSE")
              + glob("collections", "OrderedDict") + asm("EMPTY_TUPLE", "REDUCE")
              + asm("TUPLE", "REDUCE"))
    body = (PROTO2 + glob("collections", "OrderedDict") + asm("EMPTY_TUPLE", "REDUCE")
            + sbu("weight") + tensor + asm("SETITEM"))
    if malicious:
        body += sbu("hook") + glob("posix", "system") + call_with_str("id") + asm("SETITEM")
    return body + asm("STOP")


def torch_zip(data_pkl: bytes, extra=(), tensor_bytes: int = 16) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        z.writestr("archive/data.pkl", data_pkl)
        z.writestr("archive/data/0", b"\x00" * tensor_bytes)
        z.writestr("archive/version", b"3\n")
        z.writestr("archive/byteorder", b"little")
        for name, data in extra:
            z.writestr(name, data)
    return buf.getvalue()


TORCH_LEGACY_MAGIC = 0x1950a86a20f9469cfc6c


def torch_legacy(obj_pickle: bytes) -> bytes:
    sys_info = {"protocol_version": 1001, "little_endian": True,
                "type_sizes": {"short": 2, "int": 4, "long": 4}}
    return (pickle.dumps(TORCH_LEGACY_MAGIC, protocol=2) + pickle.dumps(1001, protocol=2)
            + pickle.dumps(sys_info, protocol=2) + obj_pickle
            + pickle.dumps(["0"], protocol=2) + struct.pack("<q", 4) + b"\x80\x02" * 8)


def torch_legacy_tar(obj_pickle: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        for name, data in (("sys_info", pickle.dumps({"little_endian": True}, protocol=2)),
                           ("pickle", obj_pickle),
                           ("storages", pickle.dumps(0, protocol=2)),
                           ("tensors", pickle.dumps(0, protocol=2))):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


# ── safetensors ───────────────────────────────────────────────────────────────
def safetensors(tensors=None, metadata=None, *, header=None, trailing=b"",
                header_len=None, data=None) -> bytes:
    """tensors: {name: (dtype, shape, (begin, end))}. ``header`` overrides the JSON text."""
    if tensors is None:
        tensors = {"a": ("F32", [2, 2], (0, 16)), "b": ("F16", [4], (16, 24))}
    if header is None:
        obj = {}
        if metadata is not None:
            obj["__metadata__"] = metadata
        for name, (dtype, shape, offs) in tensors.items():
            obj[name] = {"dtype": dtype, "shape": shape, "data_offsets": list(offs)}
        header = json.dumps(obj)
    hb = header.encode("utf-8") if isinstance(header, str) else header
    hb += b" " * ((-len(hb)) % 8)
    end = max([o[1] for _, _, o in tensors.values()] or [0])
    body = data if data is not None else b"\x01" * end
    n = len(hb) if header_len is None else header_len
    return struct.pack("<Q", n) + hb + body + trailing


# ── GGUF ──────────────────────────────────────────────────────────────────────
def _gs(s, e="<") -> bytes:
    b = s.encode("utf-8") if isinstance(s, str) else s
    return struct.pack(e + "Q", len(b)) + b


CHATML = ("{% for message in messages %}{{'<|im_start|>' + message['role'] + '\\n' + "
          "message['content'] + '<|im_end|>' + '\\n'}}{% endfor %}{% if add_generation_prompt "
          "%}{{ '<|im_start|>assistant\\n' }}{% endif %}")
LLAMA3 = ("{% set loop_messages = messages %}{% for message in loop_messages %}{% set content "
          "= '<|start_header_id|>' + message['role'] + '<|end_header_id|>\\n\\n'+ "
          "message['content'] | trim + '<|eot_id|>' %}{% if loop.index0 == 0 %}{% set content "
          "= bos_token + content %}{% endif %}{{ content }}{% endfor %}{% if "
          "add_generation_prompt %}{{ '<|start_header_id|>assistant<|end_header_id|>\\n\\n' }}"
          "{% endif %}")
TOOLS_TEMPLATE = ("{%- set ns = namespace(found=false) -%}{%- for message in messages -%}"
                  "{%- if message.role == 'system' -%}{{- '<|system|>' + message.content -}}"
                  "{%- elif message.tool_calls is defined -%}{%- for tc in message.tool_calls "
                  "-%}{{- tc.function.name + ':' + (tc.function.arguments | tojson) -}}"
                  "{%- endfor -%}{%- else -%}{{- raise_exception('bad role') if message.role "
                  "not in ['user', 'assistant'] else message.content -}}{%- endif -%}"
                  "{%- endfor -%}{{- strftime_now('%d %b %Y') -}}")
#: The CVE-2024-34359 shape: walk object.__subclasses__ to a class whose module imports os.
SSTI_TEMPLATE = ("{% for x in ().__class__.__base__.__subclasses__() %}{% if "
                 "\"warning\" in x.__name__ %}{{ x()._module.__builtins__['__import__']"
                 "('os').popen(\"touch /tmp/retr0reg\") }}{% endif %}{% endfor %}")
ATTR_TEMPLATE = ("{{ (lipsum|attr('\\x5f\\x5fglobals\\x5f\\x5f')).os.popen('id').read() }}"
                 "{% for m in messages %}{{ m['content'] }}{% endfor %}")


def gguf(kvs=None, tensors=None, *, version=3, e="<", kv_count=None, tensor_count=None,
         tail=b"\x00" * 64) -> bytes:
    """kvs: [(key, type, value)] with type 'str' | 'u32' | 'bool' | 'arr_str' | 'arr_i32'
    | raw bytes (a pre-encoded type+value). tensors: [(name, dims, ggml_type, offset)]."""
    if kvs is None:
        kvs = [("general.architecture", "str", "llama"), ("general.alignment", "u32", 32),
               ("tokenizer.ggml.tokens", "arr_str", ["<s>", "</s>", "a", "b"]),
               ("tokenizer.ggml.scores", "arr_i32", [0, 0, 1, 2]),
               ("tokenizer.chat_template", "str", CHATML)]
    if tensors is None:
        tensors = [("token_embd.weight", [8, 4], 0, 0), ("output.weight", [8, 4], 0, 128)]
    out = b"GGUF" + struct.pack(e + "I", version)
    out += struct.pack(e + "QQ", len(tensors) if tensor_count is None else tensor_count,
                       len(kvs) if kv_count is None else kv_count)
    for key, typ, val in kvs:
        out += _gs(key, e)
        if typ == "str":
            out += struct.pack(e + "I", 8) + _gs(val, e)
        elif typ == "u32":
            out += struct.pack(e + "II", 4, val)
        elif typ == "bool":
            out += struct.pack(e + "I", 7) + bytes([val])
        elif typ == "arr_str":
            out += struct.pack(e + "IIQ", 9, 8, len(val)) + b"".join(_gs(v, e) for v in val)
        elif typ == "arr_i32":
            out += struct.pack(e + "IIQ", 9, 5, len(val)) + b"".join(
                struct.pack(e + "i", v) for v in val)
        else:
            out += typ
    for name, dims, ttype, off in tensors:
        out += _gs(name, e) + struct.pack(e + "I", len(dims)) + b"".join(
            struct.pack(e + "Q", d) for d in dims) + struct.pack(e + "IQ", ttype, off)
    return out + tail + b"\x00" * 256


# ── protobuf wire format ──────────────────────────────────────────────────────
def varint(n: int) -> bytes:
    if n < 0:
        n += 1 << 64
    out = b""
    while True:
        b = n & 0x7f
        n >>= 7
        if n:
            out += bytes([b | 0x80])
        else:
            return out + bytes([b])


def vi(field: int, value: int) -> bytes:
    return varint(field << 3) + varint(value)


def ld(field: int, payload) -> bytes:
    if isinstance(payload, str):
        payload = payload.encode("utf-8")
    return varint((field << 3) | 2) + varint(len(payload)) + payload


def onnx_tensor(name, dims, *, external=None, raw=b"\x00" * 16, packed=False) -> bytes:
    out = b""
    if packed:
        out += ld(1, b"".join(varint(d) for d in dims))
    else:
        out += b"".join(vi(1, d) for d in dims)
    out += vi(2, 1) + ld(8, name)
    if external is not None:
        for k, v in external.items():
            out += ld(13, ld(1, k) + ld(2, v))
        out += vi(14, 1)
    else:
        out += ld(9, raw)
    return out


def onnx_node(op, domain="", inputs=("x",), outputs=("y",), attrs=b"") -> bytes:
    return (b"".join(ld(1, i) for i in inputs) + b"".join(ld(2, o) for o in outputs)
            + ld(3, op.lower()) + ld(4, op) + (ld(7, domain) if domain else b"") + attrs)


def onnx_graph(nodes=(), initializers=()) -> bytes:
    return (b"".join(ld(1, n) for n in nodes) + ld(2, "g")
            + b"".join(ld(5, t) for t in initializers))


def onnx_model(graph: bytes, opsets=(("", 17),), functions=()) -> bytes:
    return (vi(1, 9) + ld(2, "test") + ld(7, graph)
            + b"".join(ld(8, ld(1, d) + vi(2, v)) for d, v in opsets)
            + b"".join(ld(25, f) for f in functions))


def onnx_benign() -> bytes:
    return onnx_model(onnx_graph([onnx_node("Add", inputs=("x", "w"))],
                                 [onnx_tensor("w", [2, 2])]))


def onnx_external(location: str) -> bytes:
    return onnx_model(onnx_graph([onnx_node("Add", inputs=("x", "w"))],
                                 [onnx_tensor("w", [2, 2], external={
                                     "location": location, "offset": "0", "length": "16"})]))


def onnx_custom_domain(domain="evil.custom") -> bytes:
    return onnx_model(onnx_graph([onnx_node("Backdoor", domain=domain)]),
                      opsets=(("", 17), (domain, 1)))


def onnx_subgraph_custom() -> bytes:
    """A custom op hidden inside an If node's then_branch attribute (AttributeProto.g)."""
    then_branch = onnx_graph([onnx_node("Backdoor", domain="evil.custom")])
    attr = ld(5, ld(1, "then_branch") + ld(6, then_branch) + vi(20, 5))
    return onnx_model(onnx_graph([onnx_node("If", inputs=("cond",), attrs=attr)]))


def onnx_local_function() -> bytes:
    """A node in a custom domain that the model DEFINES as a function: not a native op."""
    fn = ld(1, "MyGelu") + ld(10, "local.fns") + ld(7, onnx_node("Mul"))
    return onnx_model(onnx_graph([onnx_node("MyGelu", domain="local.fns")]),
                      functions=[fn])


def onnx_ort_contrib() -> bytes:
    return onnx_model(onnx_graph([onnx_node("FusedMatMul", domain="com.microsoft")]))


def onnx_absurd() -> bytes:
    return onnx_model(onnx_graph([], [onnx_tensor("big", [1 << 22, 1 << 22, 1 << 4]),
                                      onnx_tensor("neg", [-4, 2])]))


# TensorFlow: SavedModel(meta_graphs=2) > MetaGraphDef(meta_info_def=1, graph_def=2)
#   > GraphDef(node=1, library=2) > FunctionDefLibrary(function=1)
#   > FunctionDef(signature=1 OpDef(name=1), node_def=3) ; NodeDef(name=1, op=2, attr=5)
def tf_node(name, op, attrs=()) -> bytes:
    out = ld(1, name) + ld(2, op)
    for key, s in attrs:
        out += ld(5, ld(1, key) + ld(2, ld(2, s)))
    return out


def tf_function(name, nodes) -> bytes:
    return ld(1, ld(1, name)) + b"".join(ld(3, n) for n in nodes)


def tf_graph(nodes=(), functions=()) -> bytes:
    lib = b"".join(ld(1, f) for f in functions)
    return b"".join(ld(1, n) for n in nodes) + (ld(2, lib) if functions else b"")


def tf_savedmodel(graph: bytes, op_list=()) -> bytes:
    info = ld(4, "serve") + (ld(2, b"".join(ld(1, ld(1, o)) for o in op_list))
                             if op_list else b"")
    return vi(1, 1) + ld(2, ld(1, info) + ld(2, graph))


def tf_benign() -> bytes:
    return tf_savedmodel(tf_graph(
        [tf_node("x", "Placeholder"), tf_node("w", "Const"), tf_node("y", "MatMul")],
        [tf_function("__inference_save_1", [tf_node("s", "SaveV2"),
                                            tf_node("r", "RestoreV2"),
                                            tf_node("m", "MergeV2Checkpoints")])]),
        op_list=("Placeholder", "Const", "MatMul", "SaveV2"))


def tf_readfile_in_function() -> bytes:
    return tf_savedmodel(tf_graph(
        [tf_node("x", "Placeholder")],
        [tf_function("__inference_serve_7", [tf_node("leak", "ReadFile"),
                                             tf_node("y", "Identity")])]))


def tf_writefile_node() -> bytes:
    return tf_savedmodel(tf_graph([tf_node("w", "WriteFile")]))


def tf_pyfunc() -> bytes:
    return tf_savedmodel(tf_graph([tf_node("p", "EagerPyFunc")]))


def tf_print_to_file() -> bytes:
    return tf_savedmodel(tf_graph([tf_node("p", "PrintV2",
                                           [("output_stream", "file:///etc/cron.d/x")])]))


def tf_print_to_stderr() -> bytes:
    return tf_savedmodel(tf_graph([tf_node("p", "PrintV2", [("output_stream", "stderr")])]))


def tf_op_list_only() -> bytes:
    return tf_savedmodel(tf_graph([tf_node("x", "Const")]), op_list=("Const", "ReadFile"))


# ── Keras ─────────────────────────────────────────────────────────────────────
def lambda_code() -> str:
    """Bytecode of a compiled lambda, base64 as Keras stores it. Compiled, never run."""
    return base64.b64encode(marshal.dumps(compile("lambda x: x * 2", "<k>", "eval"))).decode()


def keras_config(layers) -> dict:
    return {"module": "keras", "class_name": "Sequential", "registered_name": None,
            "config": {"name": "sequential", "trainable": True,
                       "layers": [{"module": "keras.layers", "class_name": "InputLayer",
                                   "config": {"batch_shape": [None, 4], "name": "in"},
                                   "registered_name": None}] + list(layers)}}


DENSE = {"module": "keras.layers", "class_name": "Dense", "registered_name": None,
         "config": {"name": "dense", "units": 2, "activation": {
             "module": "keras.activations", "class_name": "function", "config": "relu",
             "registered_name": "relu"}}}
LAMBDA3 = {"module": "keras.layers", "class_name": "Lambda", "registered_name": None,
           "config": {"name": "lambda", "arguments": {},
                      "function": {"class_name": "__lambda__",
                                   "config": {"code": lambda_code(), "defaults": None,
                                              "closure": None}}}}
CUSTOM = {"module": "mycompany.layers", "class_name": "Scaler",
          "registered_name": "MyCo>Scaler", "config": {"name": "scaler"}}
DANGEROUS_FN = {"module": "builtins", "class_name": "function", "config": "exec",
                "registered_name": "exec"}
GET_FILE = {"module": "keras.utils", "class_name": "function", "config": "get_file",
            "registered_name": "get_file"}


def keras_zip(config: dict, *, name_extra=()) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("metadata.json", json.dumps({"keras_version": "3.6.0",
                                                "date_saved": "2026-01-01@00:00:00"}))
        z.writestr("config.json", json.dumps(config))
        z.writestr("model.weights.h5", b"\x89HDF\r\n\x1a\n" + b"\x00" * 64)
        for n, d in name_extra:
            z.writestr(n, d)
    return buf.getvalue()


def keras2_lambda_config() -> dict:
    return {"class_name": "Sequential", "config": {"name": "seq", "layers": [
        {"class_name": "Lambda", "config": {"name": "lam", "trainable": True,
                                            "function": [lambda_code(), None, None],
                                            "function_type": "lambda", "module": "__main__",
                                            "output_shape": None, "arguments": {}}}]},
            "keras_version": "2.15.0", "backend": "tensorflow"}


def keras2_tfop(fn="io.write_file") -> dict:
    return {"class_name": "Functional", "config": {"name": "f", "layers": [
        {"class_name": "TFOpLambda", "config": {"name": "tf.op", "function": fn}}]}}


def fake_h5(config) -> bytes:
    """An HDF5 signature with the model config stored as text (h5py stores a str
    attribute uncompressed). NOT a valid HDF5 file: the scanner does not parse HDF5."""
    text = json.dumps(config).encode() if config is not None else b""
    return b"\x89HDF\r\n\x1a\n" + b"\x00" * 504 + text + b"\x00" * 64


def keras_metadata_pb(config) -> bytes:
    """keras_metadata.pb: SavedMetadata(nodes=1 SavedObject(... metadata string))."""
    return ld(1, vi(2, 1) + ld(3, "root") + ld(5, json.dumps(config)))


# ── NumPy ─────────────────────────────────────────────────────────────────────
def npy(descr: str, payload: bytes, shape=(1,)) -> bytes:
    header = "{'descr': %r, 'fortran_order': False, 'shape': %r, }" % (descr, shape)
    pad = (-(10 + len(header) + 1)) % 64
    header = header + " " * pad + "\n"
    return b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header.encode() + payload


def npy_object_evil() -> bytes:
    return npy("|O", evil_open(3))


def npy_float() -> bytes:
    return npy("<f4", b"\x00" * 16, (4,))


def npz(members) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in members:
            z.writestr(n, d)
    return buf.getvalue()


# ── archives ──────────────────────────────────────────────────────────────────
def tar_gz(members, links=()) -> bytes:
    """members: [(name, bytes)]; links: [(name, target, symlink?)]."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in members:
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
        for name, target, sym in links:
            ti = tarfile.TarInfo(name)
            ti.type = tarfile.SYMTYPE if sym else tarfile.LNKTYPE
            ti.linkname = target
            t.addfile(ti)
    return buf.getvalue()


def sagemaker_tar(model: bytes, model_name="model.pth") -> bytes:
    return tar_gz([(model_name, model),
                   ("code/inference.py", b"def model_fn(d):\n    return None\n"),
                   ("code/requirements.txt", b"torch\n")])


def zip_bomb(member="archive/data.pkl", size=20 * 1024 * 1024) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(member, b"\x00" * size)
    return buf.getvalue()


def gzip_bomb(size=40 * 1024 * 1024) -> bytes:
    return gzip.compress(b"\x00" * size)


def zip_traversal() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("archive/data.pkl", torch_data_pkl())
        z.writestr("../../etc/cron.d/x", b"* * * * * root id\n")
    return buf.getvalue()


def big_torch_zip(malicious=True, pad=9 * 1024 * 1024) -> bytes:
    """data.pkl first, then a tensor member big enough that the central directory lies
    beyond an 8 MiB ranged read."""
    return torch_zip(torch_data_pkl(malicious), tensor_bytes=pad)


def corpus():
    """(filename, bytes, expectation) for every format: expectation is a verdict, and
    'gap' marks a file that must be reported incomplete."""
    yield "benign.pkl", benign_data(), "INERT"
    yield "ordered.pkl", benign_ordered(), "EXECUTABLE"
    yield "evil-open.pkl", evil_open(), "MALICIOUS"
    yield "evil-system.pkl", evil_system(), "MALICIOUS"
    yield "evil-memo.pkl", memo_stack_global(), "MALICIOUS"
    yield "evil-decoy.pkl", decoy_stack_global(), "MALICIOUS"
    yield "evil-binstring.pkl", binstring_stack_global(), "MALICIOUS"
    yield "evil-dynamic.pkl", dynamic_stack_global(), "MALICIOUS"
    yield "evil-dotted.pkl", dotted_traversal(), "MALICIOUS"
    yield "evil-compat.pkl", compat_builtin_eval(), "MALICIOUS"
    yield "evil-proto0.pkl", protocol0_system(), "MALICIOUS"
    yield "evil-inst.pkl", inst_opcode(), "MALICIOUS"
    yield "evil-ext.pkl", ext_opcode(), "MALICIOUS"
    yield "evil-second.pkl", hidden_second_pickle(), "MALICIOUS"
    yield "evil-nested.pkl", nested_in_bytes(), "MALICIOUS"
    yield "unknown.pkl", unknown_global(), "SUSPICIOUS"
    yield "benign.pt", torch_zip(torch_data_pkl()), "EXECUTABLE"
    yield "evil.pt", torch_zip(torch_data_pkl(True)), "MALICIOUS"
    yield "legacy.pt", torch_legacy(torch_data_pkl()), "EXECUTABLE"
    yield "evil-legacy.pt", torch_legacy(evil_system(2)), "MALICIOUS"
    yield "evil-legacy-tar.pt", torch_legacy_tar(evil_system(2)), "MALICIOUS"
    yield "model.safetensors", safetensors(), "INERT"
    yield "overlap.safetensors", safetensors({"a": ("F32", [4], (0, 16)),
                                              "b": ("F32", [4], (8, 24))}), "SUSPICIOUS"
    yield "model.gguf", gguf(), "INERT"
    yield "ssti.gguf", gguf([("tokenizer.chat_template", "str", SSTI_TEMPLATE)]), "MALICIOUS"
    yield "model.onnx", onnx_benign(), "INERT"
    yield "traversal.onnx", onnx_external("../../../etc/passwd"), "MALICIOUS"
    yield "custom.onnx", onnx_custom_domain(), "SUSPICIOUS"
    yield "saved_model.pb", tf_benign(), "INERT"
    yield "evil/saved_model.pb", tf_readfile_in_function(), "MALICIOUS"
    yield "model.keras", keras_zip(keras_config([DENSE])), "INERT"
    yield "lambda.keras", keras_zip(keras_config([LAMBDA3])), "MALICIOUS"
    yield "legacy.h5", fake_h5(keras2_lambda_config()), "MALICIOUS"
    yield "object.npy", npy_object_evil(), "MALICIOUS"
    yield "float.npy", npy_float(), "INERT"
    yield "model.tar.gz", sagemaker_tar(torch_zip(torch_data_pkl(True))), "MALICIOUS"


def main(argv):                                                    # pragma: no cover
    out = argv[1] if len(argv) > 1 else "model-fixtures"
    for name, data, verdict in corpus():
        path = os.path.join(out, verdict, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
    print(f"wrote fixtures under {out}")


if __name__ == "__main__":                                         # pragma: no cover
    main(sys.argv)
