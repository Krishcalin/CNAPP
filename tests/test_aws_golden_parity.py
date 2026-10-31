"""F1 of docs/MULTICLOUD_ROADMAP.md — the golden AWS parity harness.

The multi-cloud plan keeps AWS as "provider zero": the neutral core is built BESIDE the
AWS scanner, and AWS moves onto each neutral piece only when that move provably changes
nothing. "Provably" is this file. It scans scripted estates (tests/_golden_estate.py)
end to end through a botocore-model-backed fake session (tests/_fake_aws.py), with the
clock frozen, and compares every report writer's output BYTE FOR BYTE with the golden
copies under tests/golden/<estate>/.

A refactor that is meant to change nothing must leave this green. A change that is
meant to alter AWS output regenerates the goldens deliberately, with the reason in the
commit, using one command:

    python tests/test_aws_golden_parity.py --update

Nothing is masked: with the clock frozen, two runs are identical, and a field that
needed masking would be a field nobody noticed changing. The one normalisation is
NEWLINES: the writers open their files in text mode, so they emit CRLF on Windows and LF
everywhere else. Both sides are read with universal newlines and the goldens are stored
LF (pinned in .gitattributes) — the same lesson test_correlate_frozen recorded, where a
raw-bytes pin passed only on the platform that wrote it.
"""
from __future__ import annotations

import contextlib
import datetime as _dtmod
import io
import os
import sys
import tempfile
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from _fake_aws import FakeSession            # noqa: E402
from _golden_estate import ESTATES, NOW      # noqa: E402

GOLDEN_DIR = os.path.join(HERE, "golden")
#: The scanner's own writers (what --json/--sarif/--asff/--html/--graph produce) plus the
#: hub's projection of the same scan (cnapp_service.serialize_scanner: what the console
#: and every /accounts/{id} route are built from).
OUTPUTS = ("report.json", "report.sarif", "report.asff.json", "report.html", "graph.json",
           "hub.serialized.json")

_REAL_DT, _REAL_DATE = _dtmod.datetime, _dtmod.date


class _PassesForReal(type):
    """isinstance(x, <frozen class>) must stay True for the real datetimes botocore hands
    back — the scanner type-checks timestamps, and a frozen clock must not change that."""

    def __instancecheck__(cls, obj):
        return isinstance(obj, cls._real)

    def __subclasscheck__(cls, sub):
        return issubclass(sub, cls._real)


class _FrozenDatetime(_REAL_DT, metaclass=_PassesForReal):
    _real = _REAL_DT

    @classmethod
    def now(cls, tz=None):
        return NOW.astimezone(tz) if tz else NOW.replace(tzinfo=None)

    @classmethod
    def utcnow(cls):
        return NOW.replace(tzinfo=None)

    @classmethod
    def today(cls):
        return NOW.replace(tzinfo=None)


class _FrozenDate(_REAL_DATE, metaclass=_PassesForReal):
    _real = _REAL_DATE

    @classmethod
    def today(cls):
        return NOW.date()


@contextlib.contextmanager
def frozen_clock():
    """Freeze every clock a scan reads: the ``datetime``/``date`` names engine modules
    imported, and ``time.time`` (advancing 1 ms per call, so a deadline loop still ends).
    ``time.sleep`` advances that clock instead of waiting — the scanner polls for the
    credential report and for analyzer jobs, which against a fake account is ~23 s of
    real sleeping for nothing."""
    from engine import aws_live_scanner  # noqa: F401  (load the engine before patching)
    patched = []
    for name, mod in list(sys.modules.items()):
        if not name.startswith(("engine.", "store.", "hub.")) or mod is None:
            continue
        for attr, frozen in (("datetime", _FrozenDatetime), ("date", _FrozenDate)):
            if getattr(mod, attr, None) is frozen._real:
                patched.append((mod, attr, frozen._real))
                setattr(mod, attr, frozen)
    tick = [NOW.timestamp()]

    def _time():
        tick[0] += 0.001
        return tick[0]

    def _sleep(seconds):
        tick[0] += max(0.0, float(seconds))
    real_time, real_sleep = time.time, time.sleep
    time.time, time.sleep = _time, _sleep
    try:
        yield
    finally:
        time.time, time.sleep = real_time, real_sleep
        for mod, attr, real in patched:
            setattr(mod, attr, real)


def golden_outputs(estate: str) -> dict:
    """Scan ``estate`` and return {output file: text}, exactly as the writers wrote it."""
    import json
    from engine import aws_live_scanner as A
    from hub import cnapp_service
    out = {}
    with frozen_clock(), tempfile.TemporaryDirectory() as tmp, \
            contextlib.redirect_stdout(io.StringIO()):
        s = A.AWSLiveScanner(region="us-east-1", session=FakeSession(ESTATES[estate]))
        s.run()

        def _hub(path):
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(cnapp_service.serialize_scanner(s), fh, indent=1, sort_keys=True,
                          default=str)
                fh.write("\n")
        writers = {"report.json": s.save_json, "report.sarif": s.save_sarif,
                   "report.asff.json": s.save_asff, "report.html": s.save_html,
                   "graph.json": s.graph.save_json if s.graph is not None else None,
                   "hub.serialized.json": _hub}
        for name in OUTPUTS:
            path = os.path.join(tmp, name)
            if writers[name] is None:
                text = "(no graph built)\n"
            else:
                writers[name](path)
                with open(path, encoding="utf-8") as fh:      # universal newlines
                    text = fh.read()
            out[name] = text
    return out


_CACHE: dict = {}


def _outputs(estate):
    if estate not in _CACHE:
        _CACHE[estate] = golden_outputs(estate)
    return _CACHE[estate]


def _golden(estate, name):
    path = os.path.join(GOLDEN_DIR, estate, name)
    if not os.path.isfile(path):
        pytest.fail(f"no golden for {estate}/{name}: run "
                    f"`python tests/test_aws_golden_parity.py --update`")
    with open(path, encoding="utf-8") as fh:                  # universal newlines
        return fh.read()


@pytest.mark.parametrize("estate", sorted(ESTATES))
@pytest.mark.parametrize("name", OUTPUTS)
def test_aws_output_is_byte_identical_to_golden(estate, name):
    live, gold = _outputs(estate)[name], _golden(estate, name)
    if live != gold:
        a, b = gold.splitlines(), live.splitlines()
        i = next((k for k, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
        pytest.fail(
            f"{estate}/{name} differs from its golden at line {i + 1}:\n"
            f"  golden: {a[i][:160] if i < len(a) else '<end>'}\n"
            f"  live  : {b[i][:160] if i < len(b) else '<end>'}\n"
            f"If AWS output was MEANT to change, regenerate with "
            f"`python tests/test_aws_golden_parity.py --update` and say why in the commit.")


def test_the_harness_is_deterministic():
    """Two scans of the same estate are identical — otherwise a golden is noise."""
    assert golden_outputs("exposed") == _outputs("exposed")


def test_the_exposed_estate_exercises_the_attack_path_engine():
    """A golden that never reaches the graph would pin nothing the refactor touches."""
    import json
    report = json.loads(_outputs("exposed")["report.json"])
    fired = {r.get("check_id") for r in report.get("results", []) if r.get("status") == "FAIL"}
    assert "ATTACK-01" in fired, f"the exposed estate no longer reaches ATTACK-01: {sorted(fired)[:40]}"
    assert report.get("attack_paths"), "no ranked attack paths in the exposed estate"


def _update():
    for estate in sorted(ESTATES):
        d = os.path.join(GOLDEN_DIR, estate)
        os.makedirs(d, exist_ok=True)
        for name, text in golden_outputs(estate).items():
            with open(os.path.join(d, name), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
        print(f"golden written: {estate} ({len(OUTPUTS)} files)")


if __name__ == "__main__":
    if sys.argv[1:] == ["--update"]:
        _update()
    else:
        print(__doc__)
