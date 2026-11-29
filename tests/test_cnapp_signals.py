"""F12 of docs/MULTICLOUD_ROADMAP.md — engine/cnapp_signals, the provider-neutral
detection contract.

Three guarantees. aws_cdr.NormalizedDetection IS the neutral class, so every AWS
normaliser already builds it. Model conversation content is refused on construction,
which covers the pass-through and re-projection paths test_zero_telemetry's static F2
cannot see into. And SOURCES is closed: every source a normaliser writes is registered,
every registered source is written somewhere, and every source that is not a literal
is a known pass-through.
"""
import ast
import glob
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from _layout import layer_dirs
from engine import aws_cdr, aws_malware, aws_ueba
from engine import cnapp_ref
from engine import cnapp_signals as S


def _det(**over):
    kw = dict(id="d1", source="guardduty", type="t", title="t", severity=5.0, band="Medium")
    kw.update(over)
    return S.Detection(**kw)


# ── the contract ─────────────────────────────────────────────────────────────
def test_the_aws_name_is_the_neutral_class():
    assert aws_cdr.NormalizedDetection is S.Detection
    d = _det()
    assert (d.node_kind, d.node_key, d.resource_arn, d.first_seen, d.evidence) == \
        (None, None, None, None, {})


@pytest.mark.parametrize("key", ["prompt", "Completion", "outputBodyJson", "input-body",
                                 "system_prompt", "messages"])
def test_evidence_carrying_model_content_is_refused(key):
    with pytest.raises(ValueError, match="model conversation content"):
        _det(evidence={"event": "x", key: "the customer's prompt"})


@pytest.mark.parametrize("key", ["text", "message", "content", "output", "markdown"])
def test_the_deliberately_absent_keys_are_accepted(key):
    """A scanner's own description (SARIF text, a Falco rule's output) is not model
    traffic; test_zero_telemetry explains why these keys are not on the list."""
    assert _det(evidence={key: "rule fired"}).evidence == {key: "rule fired"}


def test_a_ueba_reprojection_cannot_launder_content():
    """aws_ueba.normalize splats an anomaly's evidence, which F2 exempts because every
    anomaly writes its evidence out. The constructor is the backstop if one ever stops."""
    anomaly = aws_ueba.UebaAnomaly(
        id="u1", kind="identity", anomaly_type="new-region", title="t", band="High",
        severity=7.0, node_kind="IAMPrincipal", node_key="p", resource_arn=None,
        detail="t", evidence={"principal": "p", "prompt": "leaked"})
    with pytest.raises(ValueError):
        aws_ueba.normalize(anomaly)


def test_a_malware_passthrough_cannot_launder_content():
    with pytest.raises(ValueError):
        aws_malware._det(id="m1", source="clamav", mtype="t", title="t", severity=9.0,
                         band="Critical", ident={"instance_id": "i-1"},
                         evidence={"virus": "x", "completion": "leaked"})


# ── SOURCES is closed ────────────────────────────────────────────────────────
#: Sources that are not a literal, each with why it is not a new, unregistered one.
_PASSTHROUGH_SOURCES = {
    ("aws_airules.py", "det.source"): "rerank copies an existing detection",
    ("aws_edr.py", "rec.vendor"): "a transient detection built only to resolve a "
                                  "sensor's node; never stored",
    ("aws_malware.py", "source"): "_det's parameter; its call sites pass literals, "
                                  "which this test reads",
    ("cnapp_service_findings.py", "r['source']"): "restored from cdr_detections rows",
}


def _written_sources():
    """(literal sources, dynamic source expressions) across every module that builds a
    detection. A source counts where it is passed to a detection class or to a
    module-level helper (aws_malware._det), the two shapes a normaliser uses."""
    literal, dynamic = {}, set()
    for d in layer_dirs():
        for path in sorted(glob.glob(os.path.join(d, "*.py"))):
            src = open(path, encoding="utf-8").read()
            if "Detection(" not in src:
                continue
            tree, name = ast.parse(src), os.path.basename(path)
            consts = {t.id: n.value.value for n in tree.body if isinstance(n, ast.Assign)
                      for t in n.targets if isinstance(t, ast.Name)
                      and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)}
            helpers = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                f = node.func
                callee = f.id if isinstance(f, ast.Name) else getattr(f, "attr", None)
                if callee not in ("Detection", "NormalizedDetection") and \
                        not (isinstance(f, ast.Name) and callee in helpers):
                    continue
                for kw in node.keywords:
                    if kw.arg != "source":
                        continue
                    v = kw.value
                    if isinstance(v, ast.Constant) and isinstance(v.value, str):
                        literal.setdefault(v.value, name)
                    elif isinstance(v, ast.Name) and v.id in consts:
                        literal.setdefault(consts[v.id], name)
                    else:
                        dynamic.add((name, ast.unparse(v)))
    return literal, dynamic


def test_every_written_source_is_registered_and_every_registered_one_is_written():
    literal, _ = _written_sources()
    assert len(literal) >= 10, "the sweep found almost nothing; it is reading the wrong files"
    unregistered = {s: m for s, m in literal.items() if s not in S.SOURCES}
    assert not unregistered, f"register these in cnapp_signals.SOURCES: {unregistered}"
    stale = set(S.SOURCES) - set(literal)
    assert not stale, f"registered but no normaliser writes them: {sorted(stale)}"


def test_every_source_that_is_not_a_literal_is_a_known_passthrough():
    _, dynamic = _written_sources()
    assert dynamic == set(_PASSTHROUGH_SOURCES), (
        f"new: {sorted(dynamic - set(_PASSTHROUGH_SOURCES))}, "
        f"gone: {sorted(set(_PASSTHROUGH_SOURCES) - dynamic)}. A computed source must be "
        f"a copy of one that is already registered; say which, here.")


def test_every_source_names_its_provider():
    assert set(S.SOURCES.values()) <= set(cnapp_ref.PROVIDERS) | {cnapp_ref.SHARED}
