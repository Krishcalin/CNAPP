"""Follow-ups the agents of the 2026-11-09 adversarial review noticed but did not fix
(docs/ACCUKNOX_PARITY_PLAN.md, slice P0.10). One section per item, each pinned by a
test that fails on the code before its fix.

* Validation cadence: the UNAUTHORIZED re-validation backoff documented a 24 h cap it
  could never reach. It plateaued at 16 h, the defect R-81 fixed in the scan backoff.
* npm v1 lockfile recursion: ``lockfileVersion`` 1 nests ``dependencies`` recursively and
  the parser recursed once per level. A deep lockfile raised RecursionError, which the
  side-scan caught and turned into "every package of this lockfile dropped"; deeper still,
  ``json.loads`` itself raised RecursionError, which the parser swallowed into an empty
  inventory with no note at all (R-84's defect class, in the side-scan's parser).
"""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_sidescan as ss                                    # noqa: E402
from hub import cnapp_validate                                           # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_validate import (CheckResult, ConnectionHealth,           # noqa: E402
                                ValidationResult, cadence)

ACCT = "111111111111"


# ═══════════════════════════════════════════════════════════════════════════════
# The validation cadence reaches the cap it documents
# ═══════════════════════════════════════════════════════════════════════════════
def _unauthorized():
    return ValidationResult(
        expected_account_id=ACCT, role_arn="r", region="us-east-1", org_mode=False,
        observed_account_id=ACCT, health=ConnectionHealth.UNAUTHORIZED, summary="denied",
        checks=[CheckResult("assume_role", "fail", "x", error_code="AccessDenied")])


def test_unauthorized_cadence_reaches_the_documented_24h_cap():
    seq = [cadence(ConnectionHealth.UNAUTHORIZED, n) for n in range(0, 16)]
    assert seq[0] == 15 * 60
    assert all(a <= b for a, b in zip(seq, seq[1:])), seq
    assert max(seq) == cnapp_validate._CADENCE_MAX == 24 * 3600
    # 900 * 2**6 = 16 h is the last step below the cap; the next one is the cap
    assert seq[6] == 16 * 3600 and seq[7] == 24 * 3600 and seq[-1] == 24 * 3600


def test_a_connection_refused_on_every_revalidation_backs_off_to_the_cap():
    """Walk the registry's own backoff: each UNAUTHORIZED verdict raises the
    consecutive-failure count, and the next re-validation lands one doubling later
    until the documented cap holds it."""
    reg = AccountRegistry.open(":memory:")
    reg.upsert_account(ACCT, now_epoch=1)
    t, gaps = 1000, []
    for _ in range(12):
        rec = reg.record_health(ACCT, "r", _unauthorized(), t)
        gaps.append(rec["next_due_epoch"] - t)
        t = rec["next_due_epoch"]
    assert gaps[0] == 30 * 60, "the first refusal is consecutive failure 1"
    assert all(a <= b for a, b in zip(gaps, gaps[1:])), gaps
    assert gaps[-1] == 24 * 3600 and max(gaps) == 24 * 3600, gaps
    assert gaps.index(24 * 3600) == 6, "the cap binds from the 7th consecutive refusal"


# ═══════════════════════════════════════════════════════════════════════════════
# npm v1 lockfiles: walked iteratively, and a decoder limit is said, never swallowed
# ═══════════════════════════════════════════════════════════════════════════════
def _npm_v1_chain(depth: int) -> bytes:
    """A lockfileVersion 1 document nesting ``depth`` packages one inside the next,
    written by hand (json.dumps would itself recurse once per level)."""
    head = '{"lockfileVersion": 1, "dependencies": {"root": '
    levels = "".join('{"version": "1.0.%d", "dependencies": {"p%d": ' % (i, i)
                     for i in range(depth))
    return (head + levels + '{"version": "9.9.9"}' + "}}" * depth + "}}").encode()


def _recursive_v1(deps, out):
    """The pre-fix walk, the reference for the order the iterative one must keep."""
    if not isinstance(deps, dict):
        return
    for name, node in deps.items():
        if isinstance(node, dict):
            out.append((name, node.get("version")))
            _recursive_v1(node.get("dependencies"), out)


def test_a_deep_npm_v1_lockfile_is_inventoried_whole():
    """1,500 levels decode fine but recursed past the interpreter's limit: the parser
    raised RecursionError and the side-scan dropped every package of the file."""
    pkgs = ss.parse_package_lock(_npm_v1_chain(1500))
    names = [p.name for p in pkgs]
    assert len(pkgs) == 1501 and names[0] == "root" and names[-1] == "p1499"
    assert pkgs[-1].version == "9.9.9" and all(p.ecosystem == "npm" for p in pkgs)


def test_the_iterative_walk_keeps_the_recursive_order_and_dedup():
    doc = {"lockfileVersion": 1, "dependencies": {
        "a": {"version": "1", "dependencies": {
            "b": {"version": "2", "dependencies": {"c": {"version": "3"}}},
            "d": {"version": "4"}}},
        "e": {"version": "5", "dependencies": {"b": {"version": "2"}, "f": "not-a-node"}},
        "g": {"version": "6", "dependencies": ["not", "a", "dict"]}}}
    ref: list = []
    _recursive_v1(doc["dependencies"], ref)
    want, seen = [], set()
    for k in ref:
        if k[1] and k not in seen:
            seen.add(k)
            want.append(k)
    got = [(p.name, p.version) for p in ss.parse_package_lock(json.dumps(doc).encode())]
    assert got == want == [("a", "1"), ("b", "2"), ("c", "3"), ("d", "4"), ("e", "5"),
                           ("g", "6")]


def test_a_lockfile_too_deep_to_decode_is_an_error_naming_why():
    """Deeper than json.loads reads, the parser swallowed the decoder's RecursionError
    and returned no packages, so the file read as a project with no dependencies."""
    with pytest.raises(ValueError, match="nests deeper than the JSON decoder"):
        ss.parse_package_lock(_npm_v1_chain(6000))


@pytest.mark.parametrize("depth, decodable", [(1500, True), (6000, False)])
def test_the_side_scan_inventories_or_names_a_deep_lockfile(depth, decodable):
    ext = ss.DictExtractor({"/app/package-lock.json": _npm_v1_chain(depth),
                            "/srv/package-lock.json":
                                b'{"lockfileVersion":1,"dependencies":{"lodash":'
                                b'{"version":"4.17.20"}}}'})
    notes: list = []
    pkgs = ss.collect_app_packages(ext, notes=notes)
    names = {p.name for p in pkgs}
    assert "lodash" in names, "a deep file never costs another file its packages"
    if decodable:
        assert {"root", "p0", "p1499"} <= names and not notes, notes
    else:
        assert "root" not in names
        (note,) = notes
        assert "/app/package-lock.json" in note and "nests deeper" in note, note
