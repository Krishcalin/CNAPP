"""Repo-root data files must still be found from inside a package.

Three modules locate a REPO-ROOT directory from their own __file__. When the 109
flat root modules moved into engine/ + hub/ + store/ they each went one level
down, and every one of these paths silently started pointing at a directory that
does not exist:

    engine/compliance_crosswalk  -> compliance/crosswalk.json
    engine/aws_live_scanner      -> docs/monitorcloud-mark-96.png
    hub/cnapp_server             -> frontend/dist

Only the first fails loudly. The logo read is wrapped in `except Exception`, so
a wrong path just removes the logo from every report with nothing in the log;
and the static dir is normally supplied by CNAPP_STATIC_DIR, so a wrong default
stays hidden until someone runs without it and gets a 404 console -- which has
already happened once here, from a mangled env var rather than from this code.

Neither of those announces itself, so they are pinned here instead.
"""
from __future__ import annotations

import ast
import io
import os

import pytest

from _layout import ROOT, module_path


def _assigned_paths(filename: str) -> list:
    """Every os.path.join(...) in the module that starts from __file__.

    Read from the AST rather than executed: cnapp_server's are inside factory
    functions that build a whole application, and aws_live_scanner's is inside a
    try/except that would swallow the very failure being tested.
    """
    with io.open(module_path(filename), encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    out = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "join"):
            continue
        literals = [a.value for a in node.args
                    if isinstance(a, ast.Constant) and isinstance(a.value, str)]
        if not literals:
            continue
        src = ast.dump(node.args[0]) if node.args else ""
        if "__file__" in src:
            depth = src.count("'dirname'")
            out.append((literals, depth))
    return out


CASES = [
    ("compliance_crosswalk.py", ["compliance", "crosswalk.json"]),
    ("aws_live_scanner.py", ["docs", "monitorcloud-mark-96.png"]),
    ("cnapp_server.py", ["frontend", "dist"]),
]


@pytest.mark.parametrize("filename,tail", CASES)
def test_the_path_climbs_out_of_its_package(filename, tail):
    """Two dirname() calls, not one: up out of engine/ or hub/, then to the root."""
    matches = [(lits, depth) for lits, depth in _assigned_paths(filename)
               if lits == tail]
    assert matches, f"{filename} no longer joins {tail} from __file__"
    for _, depth in matches:
        assert depth >= 2, (
            f"{filename} resolves {tail} with {depth} dirname() call(s). The "
            f"module lives one level down in a package, so a repo-root path "
            f"needs two -- with one it points inside the package, where nothing "
            f"is.")


#: Targets that are BUILD OUTPUT rather than source. frontend/dist comes from
#: `npm run build` and is gitignored, so it exists on a machine that has built
#: the console and never on a fresh checkout. Asserting it is present made this
#: guard pass locally and fail in CI -- exactly backwards for a check about
#: paths pointing at real things.
_BUILD_OUTPUT = {("frontend", "dist")}


@pytest.mark.parametrize("tail", [c[1] for c in CASES])
def test_the_target_actually_exists_at_the_repo_root(tail):
    """The other half: the path is well-formed AND the thing is really there.

    For build output the ANCHOR is what this can honestly check on a clean
    checkout -- that the parent exists, so the module climbed to the right place
    -- and the leaf is checked only where it has actually been built.
    """
    parent = os.path.join(ROOT, *tail[:-1])
    assert os.path.isdir(parent), (
        f"{'/'.join(tail[:-1])}/ is missing from the repository root, so the "
        f"module pointing at {'/'.join(tail)} is anchored somewhere wrong.")

    target = os.path.join(ROOT, *tail)
    if tuple(tail) in _BUILD_OUTPUT and not os.path.exists(target):
        pytest.skip(f"{'/'.join(tail)} is build output (npm run build) and is "
                    f"not in the repository; the anchor above is what this can "
                    f"check on a clean checkout")
    assert os.path.exists(target), (
        f"{'/'.join(tail)} is missing from the repository root. Either it moved "
        f"or the module pointing at it is now wrong.")


def test_the_crosswalk_loads_through_its_default_path():
    """The one case that can be exercised end to end without building an app."""
    from engine import compliance_crosswalk

    assert os.path.isfile(compliance_crosswalk._DEFAULT_PATH)
    assert compliance_crosswalk.get_crosswalk(), "crosswalk loaded but is empty"


def test_the_mitre_maps_load_through_their_default_paths():
    """engine/aws_mitre.py locates mitre/*.json from its own __file__ (two dirname
    climbs out of engine/). A package move would silently break both the ATT&CK and
    D3FEND screens, so pin the end-to-end load here alongside the crosswalk."""
    from engine import aws_mitre

    for path in (aws_mitre._ATTACK_PATH, aws_mitre._D3FEND_PATH):
        assert os.path.isfile(path), f"{path} missing — the mitre/ maps moved or were not shipped"
    assert aws_mitre.load_attack_map()["techniques"]
    assert aws_mitre.load_d3fend_map()["techniques"]
    assert os.path.isdir(os.path.join(ROOT, "mitre"))


def test_the_report_logo_is_readable():
    """aws_live_scanner swallows this read, so assert the file is reachable at
    the path the module computes rather than trusting the module not to raise."""
    logo = os.path.join(ROOT, "docs", "monitorcloud-mark-96.png")
    assert os.path.isfile(logo)
    with io.open(logo, "rb") as fh:
        assert fh.read(8).startswith(b"\x89PNG"), "not a PNG any more"
