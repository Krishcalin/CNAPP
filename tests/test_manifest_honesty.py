"""A manifest the side-scan could not read is SAID, never read as "no dependencies".

Follow-up to the P0.10 npm fix (AccuKnox parity): the same defect lived in the other JSON
manifest parsers and in the collector's byte cap. Each of these used to produce an
inventory with a whole file's packages silently missing.
"""
from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_sidescan as ss  # noqa: E402

GOOD_PIPFILE = b'{"default": {"requests": {"version": "==2.31.0"}}, "_meta": {}}'


@pytest.mark.parametrize("parser,what", [
    (ss.parse_pipfile_lock, "Pipfile.lock"),
    (ss.parse_package_lock, "package-lock.json"),
    (ss.parse_node_package_json, "package.json"),
])
def test_undecodable_json_is_an_error_naming_the_file_kind(parser, what):
    for bad in (b'{"default": {"requests": {"version": "==2', b"\xff\xfe not json", b""):
        with pytest.raises(ValueError, match=what):
            parser(bad)


def test_a_pipfile_lock_that_is_not_an_object_is_an_error():
    with pytest.raises(ValueError, match="not a JSON object"):
        ss.parse_pipfile_lock(b"[1, 2]")


def test_good_manifests_still_parse():
    assert [(p.name, p.version) for p in ss.parse_pipfile_lock(GOOD_PIPFILE)] == [
        ("requests", "2.31.0")]
    assert [(p.name, p.version) for p in ss.parse_node_package_json(
        b'{"name": "lodash", "version": "4.17.21"}')] == [("lodash", "4.17.21")]


def test_the_collector_names_the_corrupt_file_and_keeps_the_others():
    ext = ss.DictExtractor({
        "/app/Pipfile.lock": b'{"default": {',
        "/srv/Pipfile.lock": GOOD_PIPFILE,
    })
    notes = []
    pkgs = ss.collect_app_packages(ext, notes=notes)
    assert [(p.name, p.version) for p in pkgs] == [("requests", "2.31.0")]
    assert any("/app/Pipfile.lock" in n and "not valid JSON" in n for n in notes), notes


def test_an_oversize_manifest_is_noted_not_dropped_silently():
    ext = ss.DictExtractor({"/app/Pipfile.lock": GOOD_PIPFILE})
    notes = []
    pkgs = ss.collect_app_packages(ext, notes=notes, max_file_bytes=10)
    assert pkgs == []
    assert any("/app/Pipfile.lock" in n and "exceeds" in n for n in notes), notes


def test_many_failures_are_counted_but_capped_in_the_notes():
    files = {f"/app/node_modules/pkg{i}/package.json": b"{broken" for i in range(80)}
    notes = []
    ss.collect_app_packages(ss.DictExtractor(files), notes=notes)
    per_file = [n for n in notes if "manifest parse failed" in n]
    assert len(per_file) == ss._MANIFEST_NOTE_CAP
    assert any("30 more manifest(s) not read (80 in all)" in n for n in notes), notes[-1]
